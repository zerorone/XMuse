"""Thin HTTP client for services/xmuse-arbiter."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


class ArbiterClientError(RuntimeError):
    def __init__(self, status_code: int, error: str, message: str, payload: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error = error
        self.message = message
        self.payload = payload or {}

    def to_dict(self) -> dict[str, Any]:
        out = dict(self.payload)
        out.setdefault("error", self.error)
        out.setdefault("message", self.message)
        out["status_code"] = self.status_code
        return out


def resolve_arbiter_token(explicit: str | None = None) -> str:
    if explicit is not None:
        return explicit.strip()
    env_val = os.environ.get("XMUSE_ARBITER_TOKEN", "").strip()
    if env_val:
        return env_val
    path_val = os.environ.get("XMUSE_ARBITER_TOKEN_FILE", "").strip()
    if path_val:
        try:
            return Path(path_val).read_text(encoding="utf-8").strip()
        except OSError:
            return ""
    return ""


def resolve_arbiter_url(explicit: str | None = None) -> str:
    raw = explicit if explicit is not None else os.environ.get("XMUSE_ARBITER_URL", "http://xmuse-arbiter:8660")
    return raw.rstrip("/")


class ArbiterClient:
    """Internal HTTP client talking to xmuse-arbiter with Bearer token."""

    def __init__(self, base_url: str | None = None, token: str | None = None, timeout_s: float = 10.0) -> None:
        self._base_url = base_url
        self._token = token
        self._timeout_s = max(1.0, float(timeout_s))

    def _request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        url = f"{resolve_arbiter_url(self._base_url)}{path}"
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        tok = resolve_arbiter_token(self._token)
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=raw, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self._timeout_s) as resp:
                text = resp.read().decode("utf-8", errors="replace")
                return json.loads(text) if text else {}
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(detail)
            except Exception:
                parsed = {"error": f"http_{exc.code}", "message": detail or f"HTTP {exc.code}"}
            raise ArbiterClientError(
                exc.code,
                str(parsed.get("error") or f"http_{exc.code}"),
                str(parsed.get("message") or parsed.get("error") or f"HTTP {exc.code}"),
                payload=parsed if isinstance(parsed, dict) else {},
            ) from exc

    def list_cells(self) -> dict[str, Any]:
        return self._request("GET", "/cells")

    def open_cell(
        self,
        *,
        cell_id: str | None = None,
        url: str = "about:blank",
        title: str = "",
        egress_slot: int | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"url": url, "title": title}
        if cell_id:
            body["cell_id"] = cell_id
        if egress_slot is not None:
            body["egress_slot"] = egress_slot
        return self._request("POST", "/cells", body)

    def close_cell(self, cell_id: str, *, force: bool = False) -> dict[str, Any]:
        suffix = "?force=1" if force else ""
        return self._request("DELETE", f"/cells/{cell_id}{suffix}")

    def get_cell(self, cell_id: str) -> dict[str, Any]:
        return self._request("GET", f"/cells/{cell_id}")

    def assert_agent(self, cell_id: str, *, epoch: int, action: str, is_screenshot: bool = False) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/cells/{cell_id}/assert-agent",
            {"epoch": int(epoch), "action": action, "is_screenshot": bool(is_screenshot)},
        )

    def set_vault_filled(self, cell_id: str, *, epoch: int, unsubmitted: bool) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/cells/{cell_id}/vault-filled",
            {"epoch": int(epoch), "unsubmitted": bool(unsubmitted)},
        )

    def update_metadata(
        self,
        cell_id: str,
        *,
        epoch: int,
        url: str | None = None,
        title: str | None = None,
        clear_vault_filled_on_navigation: bool = True,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "epoch": int(epoch),
            "clear_vault_filled_on_navigation": clear_vault_filled_on_navigation,
        }
        if url is not None:
            body["url"] = url
        if title is not None:
            body["title"] = title
        return self._request("PATCH", f"/cells/{cell_id}/metadata", body)
