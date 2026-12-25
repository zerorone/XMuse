#!/usr/bin/env python3
"""XMuse Concord sidecar supervisor and internal JSON-RPC 2.0 + REST control gateway.

Listens on internal network 0.0.0.0:9090 (Bearer CONCORD_RPC_SECRET) and supervises
`concord run -c /data/concord/recipe.yaml -d /data/concord` whose mihomo-compatible
REST controller binds strictly to 127.0.0.1:19090 inside the container.

Key invariants (I4):
- Zero-reload node switching: `proxy.select` -> `PUT /proxies/egress-slot-XX`, followed
  by targeted `connection.close` closing ONLY connections belonging to the target slot
  (NEVER calling global `DELETE /connections`).
- `DIRECT` / `PASS` / reserved names are hard-rejected for all 10 slots (`1..10`).
- Subscription updates validate with `concord -t -c <candidate> --document` + I4 assertions
  BEFORE atomic swap and `PUT /configs?force=true` reload; failed updates leave the live
  config untouched.
- `probe.outboundIp` probes through local `127.0.0.1:{17890|18001..18010}` and reports
  `blocked: true` immediately when a slot is set to `REJECT`.
"""

from __future__ import annotations

import hmac
import importlib.util
import json
import os
import secrets
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable


def _load_render_module() -> Any:
    mod_name = "xmuse_concord_render_config"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    render_path = Path(__file__).resolve().parent / "render_config.py"
    spec = importlib.util.spec_from_file_location(mod_name, render_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load render_config.py from {render_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


render_mod = _load_render_module()

MAX_EGRESS_SLOTS: int = render_mod.MAX_EGRESS_SLOTS
DEFAULT_EGRESS_PORT: int = render_mod.DEFAULT_EGRESS_PORT
SLOT_PORT_BASE: int = render_mod.SLOT_PORT_BASE
DEFAULT_PROBE_URLS: tuple[str, ...] = (
    "http://api.ipify.org?format=json",
    "http://ifconfig.me/ip",
)
_MAX_BODY_BYTES = 4 * 1024 * 1024


def _utc_now_iso() -> str:
    return datetime.now(tz=timezone.utc).isoformat()


class ConcordControlError(RuntimeError):
    status_code: int = 400
    rpc_code: int = -32602
    error_code: str = "concord_error"

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"error": self.error_code, "message": self.message}
        if self.details:
            out.update(self.details)
        return out


class SubscriptionValidationError(ConcordControlError):
    status_code = 422
    rpc_code = -32001
    error_code = "subscription_validation_failed"


class ConcordUpstreamError(ConcordControlError):
    status_code = 502
    rpc_code = -32002
    error_code = "concord_controller_error"


def ensure_rpc_secret(
    env_var: str = "CONCORD_RPC_SECRET",
    file_env_var: str = "CONCORD_RPC_SECRET_FILE",
    default_path: Path = Path("/run/xmuse-concord-secret/rpc.secret"),
) -> str:
    direct = os.environ.get(env_var, "").strip()
    if direct:
        return direct
    path_raw = os.environ.get(file_env_var, "").strip()
    secret_path = Path(path_raw) if path_raw else default_path
    if secret_path.is_file():
        existing = secret_path.read_text(encoding="utf-8").strip()
        if existing:
            return existing
    secret_path.parent.mkdir(parents=True, exist_ok=True)
    minted = secrets.token_urlsafe(32)
    # Readable by sibling non-root xmuse containers (xmuse-core, xmuse-web) mounting this dir :ro.
    render_mod.write_text_atomic(secret_path, f"{minted}\n", mode=0o644)
    return minted


def parse_slot_identifier(raw: Any, *, allow_default: bool = False) -> int:
    if isinstance(raw, bool):
        raise ConcordControlError("slot must be an integer, not boolean")
    if isinstance(raw, str):
        cleaned = raw.strip().lower()
        if allow_default and cleaned in ("0", "default", "default-egress"):
            return 0
        if cleaned.startswith("egress-slot-"):
            cleaned = cleaned[len("egress-slot-") :]
        elif cleaned.startswith("win-slot-"):
            cleaned = cleaned[len("win-slot-") :]
        elif cleaned.startswith("slot-"):
            cleaned = cleaned[len("slot-") :]
        try:
            num = int(cleaned)
        except ValueError as exc:
            raise ConcordControlError(f"Invalid slot identifier {raw!r}") from exc
    elif isinstance(raw, int):
        num = raw
    else:
        raise ConcordControlError(f"Invalid slot identifier {raw!r}")

    if allow_default and num == 0:
        return 0
    if num < 1 or num > MAX_EGRESS_SLOTS:
        lo = 0 if allow_default else 1
        raise ConcordControlError(f"slot must be between {lo} and {MAX_EGRESS_SLOTS}, got {num}")
    return num


def match_slot_connection(conn: dict[str, Any], slot: int) -> bool:
    """Return True iff a Concord /connections entry belongs to `slot` (1..10)."""
    group_name = render_mod.slot_group_name(slot)
    listener_name = render_mod.slot_listener_name(slot)
    port_str = str(render_mod.slot_port(slot))

    meta = conn.get("metadata")
    if isinstance(meta, dict):
        if str(meta.get("inboundName") or "").strip() == listener_name:
            return True
        if str(meta.get("inboundPort") or "").strip() == port_str:
            return True
        if str(meta.get("specialProxy") or "").strip() == group_name:
            return True

    chains = conn.get("chains")
    if isinstance(chains, list) and any(str(c) == group_name for c in chains):
        return True
    return False


class ConcordRestClient:
    """Thin client for Concord's local Clash/mihomo REST external-controller."""

    def __init__(self, base_url: str, secret: str = "", timeout_s: float = 5.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.secret = secret
        self.timeout_s = max(1.0, float(timeout_s))

    def _request(
        self,
        method: str,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        timeout_s: float | None = None,
    ) -> Any:
        url = f"{self.base_url}{path}"
        headers = {"Accept": "application/json"}
        if self.secret:
            headers["Authorization"] = f"Bearer {self.secret}"
        raw: bytes | None = None
        if body is not None:
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=raw, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout_s or self.timeout_s) as resp:
                data = resp.read()
                if not data:
                    return {}
                return json.loads(data.decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace").strip()
            raise ConcordUpstreamError(
                f"Concord controller {method} {path} returned HTTP {exc.code}: {detail or exc.reason}",
                details={"upstream_status": exc.code},
            ) from exc
        except (OSError, json.JSONDecodeError) as exc:
            raise ConcordUpstreamError(
                f"Concord controller {method} {path} failed: {exc}"
            ) from exc

    def version(self) -> dict[str, Any]:
        res = self._request("GET", "/version", timeout_s=2.5)
        return res if isinstance(res, dict) else {}

    def get_proxies(self) -> dict[str, Any]:
        res = self._request("GET", "/proxies")
        proxies = res.get("proxies") if isinstance(res, dict) else None
        return proxies if isinstance(proxies, dict) else {}

    def select_proxy(self, group_name: str, node_name: str) -> None:
        encoded = urllib.parse.quote(group_name, safe="")
        self._request("PUT", f"/proxies/{encoded}", body={"name": node_name})

    def get_connections(self) -> list[dict[str, Any]]:
        res = self._request("GET", "/connections")
        conns = res.get("connections") if isinstance(res, dict) else None
        return [c for c in conns if isinstance(c, dict)] if isinstance(conns, list) else []

    def close_connection(self, conn_id: str) -> None:
        cid = str(conn_id).strip()
        if not cid:
            raise ConcordControlError("Refusing to close empty connection id (global close forbidden)")
        encoded = urllib.parse.quote(cid, safe="")
        self._request("DELETE", f"/connections/{encoded}")

    def reload_config(self, recipe_path: str) -> None:
        self._request("PUT", "/configs?force=true", body={"path": recipe_path}, timeout_s=15.0)


def default_http_probe(proxy_url: str, probe_urls: tuple[str, ...], timeout_s: float = 5.0) -> tuple[str, float]:
    """Perform a real HTTP GET through `proxy_url` and extract the observed outbound IP and RTT ms."""
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
    )
    last_err: Exception | None = None
    for target in probe_urls:
        t0 = time.monotonic()
        req = urllib.request.Request(target, headers={"User-Agent": "XMuse-Egress-Probe/1.0"})
        try:
            with opener.open(req, timeout=timeout_s) as resp:
                raw = resp.read(4096).decode("utf-8", errors="replace").strip()
                rtt_ms = round((time.monotonic() - t0) * 1000.0, 1)
                if resp.status >= 400:
                    raise OSError(f"probe returned HTTP {resp.status}")
                ip = _extract_ip_from_probe_body(raw)
                if ip:
                    return ip, rtt_ms
                raise OSError(f"probe response missing IP: {raw[:80]!r}")
        except Exception as exc:
            last_err = exc
    raise OSError(str(last_err) if last_err else "outbound IP probe failed")


def _extract_ip_from_probe_body(raw: str) -> str:
    text = raw.strip()
    if not text:
        return ""
    if text.startswith("{"):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                for key in ("ip", "origin", "query", "address"):
                    val = parsed.get(key)
                    if isinstance(val, str) and val.strip():
                        return val.strip().split(",")[0].strip()
        except json.JSONDecodeError:
            pass
    first_line = text.splitlines()[0].strip()
    if first_line and len(first_line) <= 64 and " " not in first_line:
        return first_line
    return ""


class ConcordGatewayManager:
    """Coordinates rendered Concord compose files, slot selections, targeted cleanup, and probing."""

    def __init__(
        self,
        *,
        data_dir: Path,
        controller: ConcordRestClient,
        controller_bind: str = render_mod.DEFAULT_CONTROLLER_BIND,
        controller_secret: str = "",
        concord_bin: str = "/opt/concord/concord",
        validate_fn: Callable[[Path], dict[str, Any]] | None = None,
        probe_urls: tuple[str, ...] | None = None,
        proxy_url_for_slot: Callable[[int], str] | None = None,
        probe_timeout_s: float = 5.0,
    ) -> None:
        self.data_dir = data_dir
        self.controller = controller
        self.controller_bind = controller_bind
        self.controller_secret = controller_secret
        self.concord_bin = concord_bin
        self._validate_fn = validate_fn or (
            lambda p: render_mod.validate_with_concord_binary(p, concord_bin=self.concord_bin)
        )
        env_probe = os.environ.get("XMUSE_EGRESS_PROBE_URL", "").strip()
        if probe_urls is not None:
            self.probe_urls = probe_urls
        elif env_probe:
            self.probe_urls = (env_probe,)
        else:
            self.probe_urls = DEFAULT_PROBE_URLS
        self._proxy_url_for_slot = proxy_url_for_slot or (
            lambda slot: f"http://127.0.0.1:{DEFAULT_EGRESS_PORT if slot == 0 else render_mod.slot_port(slot)}"
        )
        self.probe_timeout_s = max(0.5, float(probe_timeout_s))
        self._lock = threading.RLock()
        self._state_path = self.data_dir / "slots.json"
        self._selected_slots: dict[int, str] = {}
        self._safe_nodes: list[str] = []
        self._rejected_reasons: list[str] = []
        self._sub_meta: dict[str, Any] = {
            "node_count": 0,
            "rejected_count": 0,
            "rejected_reasons": [],
            "updated_at": None,
            "digest": None,
        }
        self._load_state()

    def _load_state(self) -> None:
        if not self._state_path.is_file():
            return
        try:
            raw = json.loads(self._state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if not isinstance(raw, dict):
            return
        slots_raw = raw.get("selected_slots")
        if isinstance(slots_raw, dict):
            for k, v in slots_raw.items():
                try:
                    slot = render_mod.validate_slot_number(int(k))
                except (TypeError, ValueError):
                    continue
                if isinstance(v, str) and v.strip() and not render_mod.is_forbidden_node_name(v):
                    self._selected_slots[slot] = v.strip()
        if isinstance(raw.get("safe_nodes"), list):
            self._safe_nodes = [str(n) for n in raw["safe_nodes"] if isinstance(n, str)]
        if isinstance(raw.get("subscription"), dict):
            self._sub_meta.update(raw["subscription"])

    def _save_state_locked(self) -> None:
        payload = {
            "selected_slots": {str(k): v for k, v in sorted(self._selected_slots.items())},
            "safe_nodes": list(self._safe_nodes),
            "subscription": dict(self._sub_meta),
        }
        render_mod.write_text_atomic(
            self._state_path,
            json.dumps(payload, ensure_ascii=False, indent=2),
            mode=0o600,
        )

    def bootstrap_config(self, *, run_validator: bool = True) -> Path:
        """Ensure initial subscription.yaml and recipe.yaml exist and pass I4 invariants."""
        with self._lock:
            self.data_dir.mkdir(parents=True, exist_ok=True)
            sub_path = self.data_dir / "subscription.yaml"
            raw_sub = sub_path.read_text(encoding="utf-8") if sub_path.is_file() else ""
            rendered = render_mod.render_files(
                data_dir=self.data_dir,
                subscription_yaml=raw_sub,
                selected_slots=self._selected_slots,
                controller_bind=self.controller_bind,
                controller_secret=self.controller_secret,
            )
            digest: str | None = None
            if run_validator:
                res = self._validate_fn(rendered["recipe_path"])
                digest = res.get("digest")
            self._safe_nodes = list(rendered["safe_nodes"])
            self._rejected_reasons = list(rendered["rejected_reasons"])
            self._sub_meta.update(
                {
                    "node_count": len(self._safe_nodes),
                    "rejected_count": len(self._rejected_reasons),
                    "rejected_reasons": list(self._rejected_reasons),
                    "digest": digest or self._sub_meta.get("digest"),
                }
            )
            self._save_state_locked()
            return Path(rendered["recipe_path"])

    def reconcile_live_slots(self) -> None:
        with self._lock:
            errors = self._reconcile_live_slots_locked()
        if errors:
            raise ConcordUpstreamError(
                "Failed to reconcile Concord slots with slots.json",
                details={"cleanup_errors": errors},
            )

    def _reconcile_live_slots_locked(self) -> list[dict[str, Any]]:
        # selected.bin can restore a previously dropped node when its name reappears.
        try:
            live = self.controller.get_proxies()
        except ConcordControlError as exc:
            return [{"operation": "get_proxies", "error": str(exc)}]

        errors: list[dict[str, Any]] = []
        for slot in range(1, MAX_EGRESS_SLOTS + 1):
            group_name = render_mod.slot_group_name(slot)
            group = live.get(group_name)
            now = group.get("now") if isinstance(group, dict) else None
            desired = self._selected_slots.get(slot, "REJECT")
            if now == desired:
                continue
            try:
                self.controller.select_proxy(group_name, desired)
            except ConcordControlError as exc:
                errors.append({"slot": slot, "operation": "select_proxy", "error": str(exc)})
        return errors

    def _read_live_proxies(self) -> tuple[bool, dict[str, Any]]:
        try:
            return True, self.controller.get_proxies()
        except ConcordUpstreamError:
            return False, {}

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            online, live_proxies = self._read_live_proxies()
            slots: list[dict[str, Any]] = []
            for slot in range(1, MAX_EGRESS_SLOTS + 1):
                gname = render_mod.slot_group_name(slot)
                grp_info = live_proxies.get(gname) if isinstance(live_proxies.get(gname), dict) else {}
                live_now = str(grp_info.get("now") or "").strip() if grp_info else ""
                live_all = grp_info.get("all") if isinstance(grp_info.get("all"), list) else None
                available = (
                    [str(x) for x in live_all if isinstance(x, str) and (x == "REJECT" or not render_mod.is_forbidden_node_name(x))]
                    if live_all is not None
                    else ["REJECT", *self._safe_nodes]
                )
                if not available or available[0] != "REJECT":
                    available = ["REJECT", *[x for x in available if x != "REJECT"]]
                selected = live_now or self._selected_slots.get(slot, "REJECT")
                if selected not in available:
                    selected = "REJECT"
                slots.append(
                    {
                        "slot": slot,
                        "group": gname,
                        "listener": render_mod.slot_listener_name(slot),
                        "port": render_mod.slot_port(slot),
                        "selected": selected,
                        "available": available,
                        "fail_closed": True,
                        "blocked": selected == "REJECT",
                        "bound_cell": f"cell-0{slot}" if slot <= 5 else None,
                    }
                )
            return {
                "concord_online": online,
                "max_egress_slots": MAX_EGRESS_SLOTS,
                "default_egress": {
                    "name": "default-egress",
                    "port": DEFAULT_EGRESS_PORT,
                    "mode": "DIRECT",
                    "rule": "MATCH,DIRECT",
                },
                "nodes": list(self._safe_nodes),
                "subscription": dict(self._sub_meta),
                "slots": slots,
            }

    def get_subscription_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "nodes": list(self._safe_nodes),
                **self._sub_meta,
            }

    def close_slot_connections(self, slot: int) -> dict[str, Any]:
        slot_num = parse_slot_identifier(slot, allow_default=False)
        group_name = render_mod.slot_group_name(slot_num)
        conns = self.controller.get_connections()
        closed_ids: list[str] = []
        failed: list[dict[str, str]] = []
        for conn in conns:
            if not match_slot_connection(conn, slot_num):
                continue
            cid = str(conn.get("id") or "").strip()
            if not cid:
                continue
            try:
                self.controller.close_connection(cid)
                closed_ids.append(cid)
            except ConcordControlError as exc:
                failed.append({"id": cid, "error": str(exc)})
        if failed:
            raise ConcordUpstreamError(
                f"Failed to close {len(failed)} stale connection(s) on {group_name}",
                details={
                    "slot": slot_num,
                    "group": group_name,
                    "closed_ids": closed_ids,
                    "failed_connections": failed,
                },
            )
        return {
            "slot": slot_num,
            "group": group_name,
            "port": render_mod.slot_port(slot_num),
            "closed_count": len(closed_ids),
            "closed_ids": closed_ids,
        }

    def select_slot(
        self,
        slot: int,
        node: str,
        *,
        close_connections: bool = True,
        probe: bool = False,
    ) -> dict[str, Any]:
        slot_num = parse_slot_identifier(slot, allow_default=False)
        node_name = str(node or "").strip()
        if not node_name:
            raise ConcordControlError("node name is required")
        if node_name.upper() != "REJECT" and render_mod.is_forbidden_node_name(node_name):
            raise ConcordControlError(
                f"Fail-Closed slot {slot_num} strictly forbids selecting {node_name!r}",
                details={"slot": slot_num, "node": node_name, "fail_closed": True},
            )
        canonical_node = "REJECT" if node_name.upper() == "REJECT" else node_name
        group_name = render_mod.slot_group_name(slot_num)

        with self._lock:
            live_proxies = self.controller.get_proxies()
            grp = live_proxies.get(group_name)
            if not isinstance(grp, dict):
                raise ConcordUpstreamError(f"Group {group_name} not present in Concord runtime")
            allowed = grp.get("all") if isinstance(grp.get("all"), list) else ["REJECT"]
            if canonical_node not in allowed:
                raise ConcordControlError(
                    f"Node {canonical_node!r} is not available in {group_name}",
                    details={"slot": slot_num, "node": canonical_node},
                )

            # Zero-reload node switch via Concord REST controller.
            self.controller.select_proxy(group_name, canonical_node)

            closed_info = (
                self.close_slot_connections(slot_num)
                if close_connections
                else {
                    "slot": slot_num,
                    "group": group_name,
                    "port": render_mod.slot_port(slot_num),
                    "closed_count": 0,
                    "closed_ids": [],
                }
            )

            if canonical_node == "REJECT":
                self._selected_slots.pop(slot_num, None)
            else:
                self._selected_slots[slot_num] = canonical_node
            self._save_state_locked()

            # Persist updated default-selected in recipe.yaml for restarts WITHOUT reloading Concord.
            sub_path = self.data_dir / "subscription.yaml"
            raw_sub = sub_path.read_text(encoding="utf-8") if sub_path.is_file() else ""
            try:
                render_mod.render_files(
                    data_dir=self.data_dir,
                    subscription_yaml=raw_sub,
                    selected_slots=self._selected_slots,
                    controller_bind=self.controller_bind,
                    controller_secret=self.controller_secret,
                )
            except Exception:
                pass

        probe_info = self.probe_outbound_ip(slot_num) if probe else None
        return {
            "slot": slot_num,
            "group": group_name,
            "port": render_mod.slot_port(slot_num),
            "selected": canonical_node,
            "blocked": canonical_node == "REJECT",
            "reloaded": False,
            "closed_connections": closed_info,
            "probe": probe_info,
        }

    def probe_outbound_ip(self, slot: int = 0) -> dict[str, Any]:
        slot_num = parse_slot_identifier(slot, allow_default=True)
        port = DEFAULT_EGRESS_PORT if slot_num == 0 else render_mod.slot_port(slot_num)
        selected = "DIRECT"
        if slot_num > 0:
            online, live_proxies = self._read_live_proxies()
            gname = render_mod.slot_group_name(slot_num)
            if online and isinstance(live_proxies.get(gname), dict):
                selected = str(live_proxies[gname].get("now") or "REJECT").strip() or "REJECT"
            else:
                selected = self._selected_slots.get(slot_num, "REJECT")
            if selected == "REJECT":
                return {
                    "slot": slot_num,
                    "port": port,
                    "selected": "REJECT",
                    "blocked": True,
                    "ip": None,
                    "rtt_ms": None,
                    "reason": "slot_set_to_reject",
                }

        proxy_url = self._proxy_url_for_slot(slot_num)
        try:
            ip, rtt_ms = default_http_probe(proxy_url, self.probe_urls, timeout_s=self.probe_timeout_s)
            return {
                "slot": slot_num,
                "port": port,
                "selected": selected,
                "blocked": False,
                "ip": ip,
                "rtt_ms": rtt_ms,
            }
        except OSError as exc:
            return {
                "slot": slot_num,
                "port": port,
                "selected": selected,
                "blocked": True,
                "ip": None,
                "rtt_ms": None,
                "error": str(exc),
            }

    def apply_subscription(self, yaml_text: str) -> dict[str, Any]:
        raw = str(yaml_text or "")
        if not raw.strip():
            raise SubscriptionValidationError("Subscription YAML cannot be empty")

        with self._lock:
            self.data_dir.mkdir(parents=True, exist_ok=True)
            cand_sub_name = "subscription.candidate.yaml"
            cand_recipe_name = "recipe.candidate.yaml"
            cand_sub_path = self.data_dir / cand_sub_name
            cand_recipe_path = self.data_dir / cand_recipe_name

            try:
                try:
                    rendered = render_mod.render_files(
                        data_dir=self.data_dir,
                        subscription_yaml=raw,
                        selected_slots=self._selected_slots,
                        controller_bind=self.controller_bind,
                        controller_secret=self.controller_secret,
                        subscription_filename=cand_sub_name,
                        recipe_filename=cand_recipe_name,
                    )
                except ValueError as exc:
                    raise SubscriptionValidationError(str(exc)) from exc

                try:
                    val_res = self._validate_fn(cand_recipe_path)
                except Exception as exc:
                    raise SubscriptionValidationError(
                        f"Subscription rejected by preflight check (active config preserved): {exc}"
                    ) from exc

                sub_path = self.data_dir / "subscription.yaml"
                recipe_path = self.data_dir / "recipe.yaml"
                prev_sub = sub_path.read_text(encoding="utf-8") if sub_path.is_file() else None
                prev_recipe = recipe_path.read_text(encoding="utf-8") if recipe_path.is_file() else None

                try:
                    final = render_mod.render_files(
                        data_dir=self.data_dir,
                        subscription_yaml=raw,
                        selected_slots=self._selected_slots,
                        controller_bind=self.controller_bind,
                        controller_secret=self.controller_secret,
                        subscription_filename="subscription.yaml",
                        recipe_filename="recipe.yaml",
                    )
                    self.controller.reload_config(str(final["recipe_path"]))
                except Exception as exc:
                    if prev_sub is not None:
                        render_mod.write_text_atomic(sub_path, prev_sub, mode=0o600)
                    if prev_recipe is not None:
                        render_mod.write_text_atomic(recipe_path, prev_recipe, mode=0o600)
                    raise SubscriptionValidationError(
                        f"Concord reload failed (previous config restored): {exc}"
                    ) from exc

                safe_set = set(final["safe_nodes"])
                dropped_slots: list[int] = []
                for slot in list(self._selected_slots.keys()):
                    if self._selected_slots[slot] not in safe_set:
                        self._selected_slots.pop(slot, None)
                        dropped_slots.append(slot)
                sorted_dropped = sorted(dropped_slots)

                # Persist reloaded runtime metadata first so on-disk state matches live Concord.
                self._safe_nodes = list(final["safe_nodes"])
                self._rejected_reasons = list(final["rejected_reasons"])
                self._sub_meta = {
                    "node_count": len(self._safe_nodes),
                    "rejected_count": len(self._rejected_reasons),
                    "rejected_reasons": list(self._rejected_reasons),
                    "updated_at": _utc_now_iso(),
                    "digest": val_res.get("digest"),
                }
                self._save_state_locked()

                # Block new connections before closing stale ones on the dropped slots.
                cleanup_errors = self._reconcile_live_slots_locked()
                for slot in sorted_dropped:
                    try:
                        self.close_slot_connections(slot)
                    except ConcordControlError as exc:
                        cleanup_errors.append({"slot": slot, "operation": "close_connections", "error": str(exc)})

                if cleanup_errors:
                    failed_slots = ", ".join(str(item.get("slot", "all")) for item in cleanup_errors)
                    raise ConcordUpstreamError(
                        "New subscription is active, but reconciliation or stale connection cleanup "
                        f"failed for slot(s): {failed_slots}",
                        details={
                            "applied": True,
                            "dropped_to_reject_slots": sorted_dropped,
                            "cleanup_errors": cleanup_errors,
                        },
                    )

                return {
                    "applied": True,
                    "node_count": len(self._safe_nodes),
                    "nodes": list(self._safe_nodes),
                    "rejected_count": len(self._rejected_reasons),
                    "rejected_reasons": list(self._rejected_reasons),
                    "dropped_to_reject_slots": sorted_dropped,
                    "digest": val_res.get("digest"),
                    "updated_at": self._sub_meta["updated_at"],
                }
            finally:
                for p in (cand_sub_path, cand_recipe_path):
                    if p.exists():
                        try:
                            p.unlink()
                        except OSError:
                            pass

    def dispatch_rpc(self, method: str, params: dict[str, Any]) -> Any:
        if method == "proxy.groups":
            return self.get_status()
        if method == "proxy.select":
            raw_slot = params.get("slot") if "slot" in params else params.get("group")
            return self.select_slot(
                raw_slot,
                str(params.get("node") or ""),
                close_connections=bool(params.get("close_connections", True)),
                probe=bool(params.get("probe", False)),
            )
        if method == "connection.close":
            raw_slot = params.get("slot") if "slot" in params else params.get("group")
            return self.close_slot_connections(raw_slot)
        if method == "probe.outboundIp":
            raw_slot = params.get("slot", 0)
            return self.probe_outbound_ip(raw_slot)
        if method == "subscription.apply":
            yaml_text = params.get("yaml") if "yaml" in params else params.get("content", "")
            return self.apply_subscription(str(yaml_text or ""))
        if method == "subscription.status":
            return self.get_subscription_status()
        raise KeyError(method)


def create_control_server(
    *,
    host: str = "0.0.0.0",
    port: int = 9090,
    manager: ConcordGatewayManager,
    rpc_secret: str,
    child_alive_fn: Callable[[], bool] | None = None,
) -> ThreadingHTTPServer:
    expected_secret = rpc_secret.strip()

    def _authorized(header_val: str | None) -> bool:
        if not expected_secret:
            return False
        if not header_val or not header_val.startswith("Bearer "):
            return False
        presented = header_val[7:].strip()
        return bool(presented) and hmac.compare_digest(presented, expected_secret)

    class ControlHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict[str, Any] | None:
            raw_len = self.headers.get("Content-Length", "0")
            try:
                length = int(raw_len)
            except ValueError:
                self._send_json(400, {"error": "invalid_content_length"})
                return None
            if length < 0 or length > _MAX_BODY_BYTES:
                self._send_json(413, {"error": "payload_too_large"})
                return None
            if length == 0:
                return {}
            raw = self.rfile.read(length)
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, {"error": "invalid_json"})
                return None
            if not isinstance(parsed, dict):
                self._send_json(400, {"error": "json_object_required"})
                return None
            return parsed

        def _require_auth(self) -> bool:
            if not _authorized(self.headers.get("Authorization")):
                self._send_json(401, {"error": "unauthorized"})
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            path = urllib.parse.urlsplit(self.path).path.rstrip("/") or "/"
            if path == "/health":
                child_ok = True if child_alive_fn is None else bool(child_alive_fn())
                ver: dict[str, Any] = {}
                ctrl_ok = False
                if child_ok:
                    try:
                        ver = manager.controller.version()
                        ctrl_ok = True
                    except ConcordUpstreamError:
                        ctrl_ok = False
                ok = child_ok and ctrl_ok
                self._send_json(
                    200 if ok else 503,
                    {
                        "status": "ok" if ok else "degraded",
                        "service": "xmuse-concord",
                        "concord_online": ctrl_ok,
                        "concord_version": ver.get("version"),
                        "max_egress_slots": MAX_EGRESS_SLOTS,
                        "default_egress_port": DEFAULT_EGRESS_PORT,
                    },
                )
                return

            if not self._require_auth():
                return

            if path == "/egress/status":
                self._send_json(200, manager.get_status())
                return
            if path == "/egress/subscription":
                self._send_json(200, manager.get_subscription_status())
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._require_auth():
                return
            path = urllib.parse.urlsplit(self.path).path.rstrip("/") or "/"
            payload = self._read_json()
            if payload is None:
                return

            if path == "/rpc":
                req_id = payload.get("id")
                if payload.get("jsonrpc") != "2.0" or not isinstance(payload.get("method"), str):
                    self._send_json(
                        200,
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request"},
                        },
                    )
                    return
                method = payload["method"]
                params = payload.get("params") or {}
                if not isinstance(params, dict):
                    self._send_json(
                        200,
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {"code": -32602, "message": "params must be an object"},
                        },
                    )
                    return
                try:
                    result = manager.dispatch_rpc(method, params)
                    self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": result})
                except KeyError:
                    self._send_json(
                        200,
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {"code": -32601, "message": f"Method not found: {method}"},
                        },
                    )
                except ConcordControlError as exc:
                    self._send_json(
                        200,
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": exc.rpc_code,
                                "message": exc.message,
                                "data": exc.to_dict(),
                            },
                        },
                    )
                return

            parts = [p for p in path.split("/") if p]
            try:
                if path == "/egress/subscription":
                    yaml_text = payload.get("yaml") if "yaml" in payload else payload.get("content", "")
                    self._send_json(200, manager.apply_subscription(str(yaml_text or "")))
                    return
                if len(parts) == 4 and parts[0] == "egress" and parts[1] == "slots":
                    raw_slot, action = parts[2], parts[3]
                    if action == "select":
                        res = manager.select_slot(
                            raw_slot,
                            str(payload.get("node") or ""),
                            close_connections=bool(payload.get("close_connections", True)),
                            probe=bool(payload.get("probe", True)),
                        )
                        self._send_json(200, res)
                        return
                    if action == "probe":
                        self._send_json(200, manager.probe_outbound_ip(raw_slot))
                        return
                    if action == "close-connections":
                        self._send_json(200, manager.close_slot_connections(raw_slot))
                        return
            except ConcordControlError as exc:
                self._send_json(exc.status_code, exc.to_dict())
                return

            self._send_json(404, {"error": "not_found"})

    return ThreadingHTTPServer((host, port), ControlHandler)


def _wait_for_controller(client: ConcordRestClient, proc: subprocess.Popen[bytes], timeout_s: float = 12.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"concord exited prematurely with code {proc.returncode}")
        try:
            client.version()
            return
        except ConcordUpstreamError:
            time.sleep(0.2)
    raise RuntimeError("Timed out waiting for Concord internal controller on 127.0.0.1:19090")


def main() -> int:
    data_dir = Path(os.environ.get("CONCORD_DATA_DIR", "/data/concord"))
    concord_bin = os.environ.get("CONCORD_BIN", "/opt/concord/concord")
    rpc_host = os.environ.get("CONCORD_RPC_HOST", "0.0.0.0")
    rpc_port = int(os.environ.get("CONCORD_RPC_PORT", "9090"))
    ctrl_bind = os.environ.get("CONCORD_CONTROLLER_BIND", render_mod.DEFAULT_CONTROLLER_BIND)

    rpc_secret = ensure_rpc_secret()
    internal_secret = secrets.token_hex(24)
    ctrl_client = ConcordRestClient(f"http://{ctrl_bind}", secret=internal_secret)
    manager = ConcordGatewayManager(
        data_dir=data_dir,
        controller=ctrl_client,
        controller_bind=ctrl_bind,
        controller_secret=internal_secret,
        concord_bin=concord_bin,
    )
    recipe_path = manager.bootstrap_config(run_validator=True)

    proc = subprocess.Popen([concord_bin, "run", "-c", str(recipe_path), "-d", str(data_dir)])
    try:
        _wait_for_controller(ctrl_client, proc)
        manager.reconcile_live_slots()
    except Exception:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        raise

    server = create_control_server(
        host=rpc_host,
        port=rpc_port,
        manager=manager,
        rpc_secret=rpc_secret,
        child_alive_fn=lambda: proc.poll() is None,
    )

    def _shutdown_handler(signum: int, _frame: Any) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown_handler)
    signal.signal(signal.SIGINT, _shutdown_handler)

    print(
        f"xmuse-concord control gateway listening on http://{rpc_host}:{rpc_port} "
        f"(default DIRECT :{DEFAULT_EGRESS_PORT}, slots 1..{MAX_EGRESS_SLOTS} :{SLOT_PORT_BASE + 1}..:{SLOT_PORT_BASE + MAX_EGRESS_SLOTS})",
        flush=True,
    )
    try:
        server.serve_forever()
    finally:
        server.server_close()
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
