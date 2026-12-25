"""Stdlib-only JSON-RPC 2.0 client for the internal xmuse-concord control gateway."""

from __future__ import annotations

import itertools
import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

MAX_EGRESS_SLOTS = 10
DEFAULT_EGRESS_PORT = 17890
SLOT_PORT_BASE = 18000
FORBIDDEN_SLOT_NODES = frozenset({"DIRECT", "PASS", "COMPATIBLE", "GLOBAL", "TAILSCALE"})


class ConcordRpcError(RuntimeError):
    """Structured error from the xmuse-concord JSON-RPC 2.0 control gateway."""

    def __init__(
        self,
        message: str,
        *,
        code: int = -32000,
        status_code: int = 502,
        data: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code
        self.data = data or {}

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "error": self.data.get("error") or "concord_rpc_error",
            "code": self.code,
            "status_code": self.status_code,
            "message": self.message,
        }
        for k, v in self.data.items():
            out.setdefault(k, v)
        return out


def resolve_concord_rpc_url(explicit: str | None = None) -> str:
    raw = (
        explicit
        if explicit is not None
        else os.environ.get("XMUSE_CONCORD_RPC_URL", "http://xmuse-concord:9090")
    )
    return raw.rstrip("/")


def resolve_concord_rpc_secret(explicit: str | None = None) -> str:
    if explicit is not None:
        return explicit.strip()
    env_val = os.environ.get("CONCORD_RPC_SECRET", "").strip()
    if env_val:
        return env_val
    path_val = os.environ.get("CONCORD_RPC_SECRET_FILE", "").strip()
    if path_val:
        try:
            return Path(path_val).read_text(encoding="utf-8").strip()
        except OSError:
            return ""
    return ""


def _validate_slot(slot: int, *, allow_default: bool = False) -> int:
    if isinstance(slot, bool) or not isinstance(slot, int):
        raise ConcordRpcError(
            f"slot must be an integer, got {slot!r}",
            code=-32602,
            status_code=400,
        )
    if allow_default and slot == 0:
        return 0
    if slot < 1 or slot > MAX_EGRESS_SLOTS:
        lo = 0 if allow_default else 1
        raise ConcordRpcError(
            f"slot must be between {lo} and {MAX_EGRESS_SLOTS}, got {slot}",
            code=-32602,
            status_code=400,
        )
    return slot


def _validate_slot_node(slot: int, node: str) -> str:
    name = str(node or "").strip()
    if not name:
        raise ConcordRpcError("node name is required", code=-32602, status_code=400)
    upper = name.upper()
    if upper in FORBIDDEN_SLOT_NODES:
        raise ConcordRpcError(
            f"Fail-Closed slot {slot} strictly forbids selecting {name!r}",
            code=-32602,
            status_code=400,
            data={"error": "forbidden_node", "slot": slot, "node": name, "fail_closed": True},
        )
    return "REJECT" if upper == "REJECT" else name


class ConcordRpcClient:
    """Internal HTTP JSON-RPC 2.0 client communicating with xmuse-concord:9090."""

    def __init__(
        self,
        base_url: str | None = None,
        secret: str | None = None,
        timeout_s: float = 15.0,
    ) -> None:
        self._base_url = base_url
        self._secret = secret
        self._timeout_s = max(1.0, float(timeout_s))
        self._ids = itertools.count(1)

    def _scrub_secret(self, text: str) -> str:
        sec = resolve_concord_rpc_secret(self._secret)
        if sec and sec in text:
            return text.replace(sec, "[REDACTED]")
        return text

    def call(self, method: str, params: dict[str, Any] | None = None) -> Any:
        url = f"{resolve_concord_rpc_url(self._base_url)}/rpc"
        req_id = next(self._ids)
        envelope = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params or {},
        }
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json; charset=utf-8",
        }
        sec = resolve_concord_rpc_secret(self._secret)
        if sec:
            headers["Authorization"] = f"Bearer {sec}"
        raw = json.dumps(envelope, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(url, data=raw, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self._timeout_s) as resp:
                body = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            detail = self._scrub_secret(exc.read().decode("utf-8", errors="replace").strip())
            raise ConcordRpcError(
                detail or f"Concord RPC HTTP {exc.code}",
                code=-32000,
                status_code=exc.code,
                data={"error": f"http_{exc.code}"},
            ) from exc
        except OSError as exc:
            raise ConcordRpcError(
                f"Unable to reach xmuse-concord RPC: {self._scrub_secret(str(exc))}",
                code=-32002,
                status_code=502,
                data={"error": "concord_unreachable"},
            ) from exc

        try:
            parsed = json.loads(body)
        except json.JSONDecodeError as exc:
            raise ConcordRpcError(
                "Invalid JSON received from xmuse-concord RPC",
                code=-32700,
                status_code=502,
            ) from exc

        if not isinstance(parsed, dict):
            raise ConcordRpcError("Malformed JSON-RPC response", code=-32603, status_code=502)
        if "error" in parsed and parsed["error"] is not None:
            err = parsed["error"] if isinstance(parsed["error"], dict) else {"message": str(parsed["error"])}
            err_data = err.get("data") if isinstance(err.get("data"), dict) else {}
            err_code = int(err.get("code", -32000))
            status = 400 if err_code == -32602 else (422 if err_code == -32001 else 502)
            raise ConcordRpcError(
                self._scrub_secret(str(err.get("message") or "Concord RPC error")),
                code=err_code,
                status_code=status,
                data=err_data,
            )
        return parsed.get("result")

    def list_groups(self) -> dict[str, Any]:
        res = self.call("proxy.groups", {})
        return res if isinstance(res, dict) else {}

    def select_proxy(self, slot: int, node: str, *, close_connections: bool = False) -> dict[str, Any]:
        slot_num = _validate_slot(slot, allow_default=False)
        node_name = _validate_slot_node(slot_num, node)
        res = self.call(
            "proxy.select",
            {
                "slot": slot_num,
                "node": node_name,
                "close_connections": bool(close_connections),
                "probe": False,
            },
        )
        return res if isinstance(res, dict) else {}

    def close_slot_connections(self, slot: int) -> dict[str, Any]:
        slot_num = _validate_slot(slot, allow_default=False)
        res = self.call("connection.close", {"slot": slot_num})
        return res if isinstance(res, dict) else {}

    def probe_outbound_ip(self, slot: int = 0) -> dict[str, Any]:
        slot_num = _validate_slot(slot, allow_default=True)
        res = self.call("probe.outboundIp", {"slot": slot_num})
        return res if isinstance(res, dict) else {}

    def switch_slot(self, slot: int, node: str, *, probe: bool = True) -> dict[str, Any]:
        """Zero-reload per-slot switch sequence: proxy.select -> connection.close -> probe.outboundIp."""
        slot_num = _validate_slot(slot, allow_default=False)
        node_name = _validate_slot_node(slot_num, node)
        selected = self.select_proxy(slot_num, node_name, close_connections=False)
        closed = self.close_slot_connections(slot_num)
        probe_res = self.probe_outbound_ip(slot_num) if probe else None
        out = dict(selected)
        out["closed_connections"] = closed
        out["probe"] = probe_res
        return out

    def apply_subscription(self, yaml_text: str) -> dict[str, Any]:
        res = self.call("subscription.apply", {"yaml": str(yaml_text or "")})
        return res if isinstance(res, dict) else {}

    def subscription_status(self) -> dict[str, Any]:
        res = self.call("subscription.status", {})
        return res if isinstance(res, dict) else {}
