"""XMuse Browser 5-Cell Arbiter HTTP Service.

Exposes:
- GET  /health
- GET  /cells                                  (list active cells + capacity)
- POST /cells                                  (open/allocate a cell; 429 CAPACITY_EXCEEDED > 5)
- GET  /cells/<cell_id>                        (get single cell lease)
- DELETE /cells/<cell_id>                      (close cell)
- POST /cells/<cell_id>/takeover               (human takeover -> epoch += 1, interactive=true)
- POST /cells/<cell_id>/handback               (human handback -> epoch += 1, interactive=false)
- POST /cells/<cell_id>/heartbeat              (viewer keepalive)
- POST /cells/<cell_id>/viewer-disconnect      (start 30s grace timer)
- POST /cells/<cell_id>/assert-agent           (fence Agent CDP action / screenshot by epoch & holder)
- POST /cells/<cell_id>/vault-filled           (toggle vault_filled_unsubmitted)
- PATCH /cells/<cell_id>/metadata              (update page url/title with epoch fence)
- GET  /cells/<cell_id>/live                   (self-hosted viewer)
- GET  /cells/<cell_id>/live/ws                (lease-gated CDP screencast)
- GET  /cells/<cell_id>/live-ws or /live/*     (legacy Steel proxy)
"""

from __future__ import annotations

import hmac
import http.client
import importlib.util
import json
import os
import re
import secrets
import select
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable


def _load_arbiter_module(name: str) -> Any:
    mod_name = f"xmuse_arbiter_{name}"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    path = Path(__file__).resolve().with_name(f"{name}.py")
    spec = importlib.util.spec_from_file_location(mod_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load arbiter module from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


_lease_mod = _load_arbiter_module("lease")
_screencast = _load_arbiter_module("screencast")
ArbiterError = _lease_mod.ArbiterError
ArbiterState = _lease_mod.ArbiterState
CellUnavailableError = _lease_mod.CellUnavailableError
NavigationFailedError = _lease_mod.NavigationFailedError

_MAX_BODY_BYTES = 1 * 1024 * 1024
_ABS_CAST_WS_RE = re.compile(r"""wss?://[^"'`\s<>]+/v1/sessions/cast""")
_REL_CAST_PATH_RE = re.compile(r"""(?<!/live)/v1/sessions/cast""")


def probe_steel_cell_ready(api_url: str, cdp_url: str, *, timeout_s: float = 2.0) -> None:
    """Verify the target Steel Browser container is reachable before allocating a lease."""
    health_url = f"{api_url.rstrip('/')}/v1/health"
    probes = [health_url]
    if cdp_url.startswith(("http://", "https://")):
        probes.append(f"{cdp_url.rstrip('/')}/json/version")
    last_err: Exception | None = None
    for url in probes:
        try:
            req = url if url == health_url else _screencast.devtools_request(url)
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                if 200 <= resp.status < 400:
                    return
        except Exception as exc:
            last_err = exc
    raise CellUnavailableError(
        "Steel Browser cell container is unreachable; start the browser profile "
        "(`docker compose --profile browser up -d`) before opening windows.",
        details={"probe_error": str(last_err) if last_err else "unreachable"},
    )


def navigate_steel_cell_cdp(
    cdp_url: str, target_url: str, *, devtools_http_url: str | None = None, timeout_s: float = 3.0
) -> None:
    """Initial navigation for Web-initiated opens via Chrome DevTools `/json/new`."""
    if not target_url or target_url == "about:blank":
        return
    encoded = urllib.parse.quote(target_url, safe=":/?&=%#+-_.~")
    try:
        base = devtools_http_url or _lease_mod.devtools_http_url_from_cdp(cdp_url)
        req = _screencast.devtools_request(f"{base.rstrip('/')}/json/new?{encoded}", method="PUT")
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            if resp.status >= 400:
                raise NavigationFailedError(
                    f"Initial CDP navigation to {target_url!r} returned HTTP {resp.status}.",
                    details={"target_url": target_url, "upstream_status": resp.status},
                )
            return
    except NavigationFailedError:
        raise
    except Exception as exc:
        raise NavigationFailedError(
            f"Initial CDP navigation to {target_url!r} failed: {exc}",
            details={"target_url": target_url, "navigation_error": str(exc)},
        ) from exc


def ensure_arbiter_token(
    env_var: str = "XMUSE_ARBITER_TOKEN",
    file_env_var: str = "XMUSE_ARBITER_TOKEN_FILE",
    default_path: Path = Path("/run/xmuse-arbiter-token/arbiter.token"),
) -> str:
    direct = os.environ.get(env_var, "").strip()
    if direct:
        return direct
    path_raw = os.environ.get(file_env_var, "").strip()
    token_path = Path(path_raw) if path_raw else default_path
    if token_path.exists():
        val = token_path.read_text(encoding="utf-8").strip()
        if val:
            return val
    token_path.parent.mkdir(parents=True, exist_ok=True)
    minted = secrets.token_urlsafe(32)
    tmp = token_path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(minted + "\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, token_path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
    return minted


def _tunnel_websocket_upgrade(
    handler: BaseHTTPRequestHandler,
    *,
    upstream_base: str,
    upstream_path: str,
    interactive: bool,
) -> None:
    """Bidirectional TCP WebSocket Upgrade tunnel for Steel Browser `/v1/sessions/cast` screencast."""
    parsed = urllib.parse.urlsplit(upstream_base)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        upstream_sock = socket.create_connection((host, port), timeout=10)
    except OSError as exc:
        err = json.dumps({"error": "steel_ws_unreachable", "message": str(exc)}, ensure_ascii=False).encode("utf-8")
        handler.send_response(502)
        handler.send_header("Content-Type", "application/json; charset=utf-8")
        handler.send_header("X-XMuse-Interactive", "true" if interactive else "false")
        handler.send_header("Content-Length", str(len(err)))
        handler.end_headers()
        handler.wfile.write(err)
        return

    try:
        req_lines = [f"GET {upstream_path} HTTP/1.1", f"Host: {host}:{port}"]
        for k, v in handler.headers.items():
            kl = k.lower()
            if kl in ("host", "authorization"):
                continue
            req_lines.append(f"{k}: {v}")
        upstream_sock.sendall(("\r\n".join(req_lines) + "\r\n\r\n").encode("iso-8859-1", errors="ignore"))

        # 切换到原始 socket 前先转发 HTTP 解析器预读的字节。
        client_sock = handler.connection
        buffered = _screencast.take_buffered(client_sock, handler.rfile)
        if buffered:
            upstream_sock.sendall(buffered)
        client_sock.settimeout(None)
        upstream_sock.settimeout(None)
        sockets = [client_sock, upstream_sock]
        while True:
            readable, _, errored = select.select(sockets, [], sockets, 30.0)
            if errored:
                break
            if not readable:
                continue
            for sock in readable:
                data = sock.recv(65536)
                if not data:
                    return
                target = upstream_sock if sock is client_sock else client_sock
                target.sendall(data)
    except OSError:
        pass
    finally:
        try:
            upstream_sock.close()
        except OSError:
            pass
        handler.close_connection = True


def _resolve_public_ws_origin(handler: BaseHTTPRequestHandler) -> str:
    fwd_host = (handler.headers.get("X-Forwarded-Host") or "").split(",")[0].strip()
    host = fwd_host or (handler.headers.get("Host") or "127.0.0.1:8080").strip()
    fwd_proto = (handler.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
    ws_scheme = "wss" if fwd_proto == "https" else "ws"
    return f"{ws_scheme}://{host}"


def _rewrite_live_html_paths(
    body: bytes,
    cell_id: str,
    interactive: bool,
    *,
    public_ws_origin: str,
) -> bytes:
    """Rewrite Steel debug HTML absolute/relative `/v1/sessions/cast` URLs through arbiter proxy."""
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return body
    prefix = f"/api/browser/cells/{cell_id}/live"
    flag = "true" if interactive else "false"
    text = _ABS_CAST_WS_RE.sub(f"{public_ws_origin}{prefix}/v1/sessions/cast", text)
    text = _REL_CAST_PATH_RE.sub(f"{prefix}/v1/sessions/cast", text)
    text = text.replace("interactive=true", f"interactive={flag}")
    return text.encode("utf-8")


def _proxy_live_view(
    handler: BaseHTTPRequestHandler,
    *,
    cell_id: str,
    upstream_base: str,
    subpath: str,
    enforced_query: str,
    interactive: bool,
) -> None:
    """Reverse-proxy Steel Browser live-view HTML/assets and WebSocket `/v1/sessions/cast`."""
    upstream_path = subpath
    if enforced_query:
        upstream_path = f"{upstream_path}?{enforced_query}"

    if (handler.headers.get("Upgrade") or "").strip().lower() == "websocket":
        _tunnel_websocket_upgrade(
            handler,
            upstream_base=upstream_base,
            upstream_path=upstream_path,
            interactive=interactive,
        )
        return

    parsed = urllib.parse.urlsplit(upstream_base)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection

    conn = conn_cls(host, port, timeout=15)
    try:
        conn.request("GET", upstream_path, headers={"Accept": handler.headers.get("Accept", "*/*")})
        resp = conn.getresponse()
        body = resp.read()
        ctype = resp.getheader("Content-Type", "text/html; charset=utf-8")
        if "text/html" in ctype.lower():
            body = _rewrite_live_html_paths(
                body,
                cell_id,
                interactive,
                public_ws_origin=_resolve_public_ws_origin(handler),
            )
        handler.send_response(resp.status)
        handler.send_header("Content-Type", ctype)
        handler.send_header("Cache-Control", "no-store")
        handler.send_header("X-XMuse-Interactive", "true" if interactive else "false")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)
    except (OSError, http.client.HTTPException) as exc:
        err = json.dumps(
            {
                "error": "steel_cell_unreachable",
                "message": f"Unable to reach Steel Browser cell live view: {exc}",
                "interactive": interactive,
            },
            ensure_ascii=False,
        ).encode("utf-8")
        handler.send_response(502)
        handler.send_header("Content-Type", "application/json; charset=utf-8")
        handler.send_header("Cache-Control", "no-store")
        handler.send_header("X-XMuse-Interactive", "true" if interactive else "false")
        handler.send_header("Content-Length", str(len(err)))
        handler.end_headers()
        handler.wfile.write(err)
    finally:
        conn.close()


def create_arbiter_server(
    *,
    host: str = "0.0.0.0",
    port: int = 8660,
    state: ArbiterState | None = None,
    auth_token: str | None = None,
    require_cell_probe: bool = False,
    cell_probe_fn: Callable[[str, str], None] | None = None,
) -> ThreadingHTTPServer:
    arbiter = state if state is not None else ArbiterState(
        state_file=Path(os.environ.get("XMUSE_ARBITER_STATE_FILE", "/data/arbiter/leases.json"))
    )
    expected_token = (auth_token or "").strip()
    probe_fn = cell_probe_fn or probe_steel_cell_ready

    def _authorized(header_val: str | None) -> bool:
        if not expected_token:
            return True
        if not header_val or not header_val.startswith("Bearer "):
            return False
        presented = header_val[7:].strip()
        return bool(presented) and hmac.compare_digest(presented, expected_token)

    class ArbiterHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            if status == HTTPStatus.UPGRADE_REQUIRED:
                self.send_header("Upgrade", "websocket")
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

        def _live_view(self, parts: list[str], query: str) -> None:
            cell_id = parts[1]
            cell = arbiter.get_cell(cell_id)
            if parts[2:] == ["live"]:
                body = _screencast.render_live_player_html(cell, _resolve_public_ws_origin(self)).encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-XMuse-Interactive", str(cell["interactive"]).lower())
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if parts[2:] == ["live", "ws"]:
                if self.headers.get("Upgrade", "").strip().lower() != "websocket":
                    self._send_json(HTTPStatus.UPGRADE_REQUIRED, {"error": "websocket_required"})
                    return
                _screencast.serve_cdp_screencast_ws(self, arbiter, cell)
                return

            _proxy_live_view(
                self,
                cell_id=cell_id,
                upstream_base=arbiter.get_upstream_api_url(cell_id),
                subpath="/" + "/".join(parts[3:]) if len(parts) > 3 else "/v1/sessions/cast",
                enforced_query=arbiter.enforce_live_query_interactive(cell_id, query),
                interactive=cell["interactive"],
            )

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path.rstrip("/") or "/"

            if path == "/health":
                summary = arbiter.list_cells()
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "service": "xmuse-arbiter",
                        "max_concurrent_windows": summary["max_concurrent_windows"],
                        "active_count": summary["active_count"],
                    },
                )
                return

            if not self._require_auth():
                return

            if path == "/cells":
                self._send_json(200, arbiter.list_cells())
                return

            parts = [p for p in path.split("/") if p]
            try:
                if len(parts) == 2 and parts[0] == "cells":
                    self._send_json(200, arbiter.get_cell(parts[1]))
                    return
                if len(parts) >= 3 and parts[0] == "cells" and parts[2] in ("live", "live-ws"):
                    self._live_view(parts, parsed.query)
                    return
            except ArbiterError as exc:
                self._send_json(exc.status_code, exc.to_dict())
                return

            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._require_auth():
                return
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path.rstrip("/") or "/"
            payload = self._read_json()
            if payload is None:
                return

            parts = [p for p in path.split("/") if p]
            try:
                if path == "/cells":
                    cell = arbiter.open_cell(
                        cell_id=payload.get("cell_id"),
                        url=str(payload.get("url") or "about:blank"),
                        title=str(payload.get("title") or ""),
                        egress_slot=payload.get("egress_slot"),
                    )
                    if require_cell_probe:
                        cid = str(cell["cell_id"])
                        api_url = arbiter.get_upstream_api_url(cid)
                        cdp_url = str(cell.get("cdp_url") or "")
                        try:
                            probe_fn(api_url, cdp_url)
                            if payload.get("navigate") is not False and cell.get("url") and cell["url"] != "about:blank":
                                navigate_steel_cell_cdp(
                                    cdp_url,
                                    str(cell["url"]),
                                    devtools_http_url=arbiter.get_upstream_devtools_http_url(cid),
                                )
                        except ArbiterError:
                            if cell.get("created") is True:
                                try:
                                    arbiter.close_cell(
                                        cid,
                                        force=False,
                                        expected_epoch=int(cell["epoch"]),
                                    )
                                except ArbiterError:
                                    pass
                            raise
                    self._send_json(HTTPStatus.CREATED, cell)
                    return

                if len(parts) == 3 and parts[0] == "cells":
                    cell_id, action = parts[1], parts[2]
                    if action == "takeover":
                        res = arbiter.takeover(cell_id, viewer_id=str(payload.get("viewer_id") or "web-owner"))
                        self._send_json(200, res)
                        return
                    if action == "handback":
                        self._send_json(200, arbiter.handback(cell_id))
                        return
                    if action == "heartbeat":
                        self._send_json(200, arbiter.mark_viewer_heartbeat(cell_id))
                        return
                    if action == "viewer-disconnect":
                        self._send_json(200, arbiter.mark_viewer_disconnected(cell_id))
                        return
                    if action == "assert-agent":
                        if "epoch" not in payload:
                            self._send_json(400, {"error": "missing_epoch", "message": "epoch is required"})
                            return
                        res = arbiter.assert_agent_action(
                            cell_id,
                            epoch=int(payload["epoch"]),
                            action=str(payload.get("action") or "cdp"),
                            is_screenshot=bool(payload.get("is_screenshot", False)),
                        )
                        self._send_json(200, res)
                        return
                    if action == "vault-filled":
                        if "epoch" not in payload:
                            self._send_json(400, {"error": "missing_epoch", "message": "epoch is required"})
                            return
                        res = arbiter.set_vault_filled_state(
                            cell_id,
                            epoch=int(payload["epoch"]),
                            unsubmitted=bool(payload.get("unsubmitted", True)),
                        )
                        self._send_json(200, res)
                        return
            except ArbiterError as exc:
                self._send_json(exc.status_code, exc.to_dict())
                return
            except ValueError as exc:
                self._send_json(400, {"error": "invalid_request", "message": str(exc)})
                return

            self._send_json(404, {"error": "not_found"})

        def do_PATCH(self) -> None:  # noqa: N802
            if not self._require_auth():
                return
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path.rstrip("/") or "/"
            payload = self._read_json()
            if payload is None:
                return
            parts = [p for p in path.split("/") if p]
            if len(parts) == 3 and parts[0] == "cells" and parts[2] == "metadata":
                if "epoch" not in payload:
                    self._send_json(400, {"error": "missing_epoch", "message": "epoch is required"})
                    return
                try:
                    res = arbiter.update_page_metadata(
                        parts[1],
                        epoch=int(payload["epoch"]),
                        url=payload.get("url"),
                        title=payload.get("title"),
                        clear_vault_filled_on_navigation=bool(
                            payload.get("clear_vault_filled_on_navigation", True)
                        ),
                    )
                    self._send_json(200, res)
                except ArbiterError as exc:
                    self._send_json(exc.status_code, exc.to_dict())
                except ValueError as exc:
                    self._send_json(400, {"error": "invalid_request", "message": str(exc)})
                return
            self._send_json(404, {"error": "not_found"})

        def do_DELETE(self) -> None:  # noqa: N802
            if not self._require_auth():
                return
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path.rstrip("/") or "/"
            parts = [p for p in path.split("/") if p]
            if len(parts) == 2 and parts[0] == "cells":
                qs = urllib.parse.parse_qs(parsed.query)
                force_raw = (qs.get("force") or [""])[0].strip().lower()
                force = force_raw in ("1", "true", "yes")
                try:
                    self._send_json(200, arbiter.close_cell(parts[1], force=force))
                except ArbiterError as exc:
                    self._send_json(exc.status_code, exc.to_dict())
                return
            self._send_json(404, {"error": "not_found"})

    return ThreadingHTTPServer((host, port), ArbiterHandler)


def build_server_from_env() -> ThreadingHTTPServer:
    host = os.environ.get("XMUSE_ARBITER_HOST", "0.0.0.0")
    port = int(os.environ.get("XMUSE_ARBITER_PORT", "8660"))
    token = ensure_arbiter_token()
    state_file = Path(os.environ.get("XMUSE_ARBITER_STATE_FILE", "/data/arbiter/leases.json"))
    require_probe = os.environ.get("XMUSE_ARBITER_PROBE_CELLS", "1").strip().lower() not in ("0", "false", "no")
    state = ArbiterState(state_file=state_file)
    return create_arbiter_server(
        host=host,
        port=port,
        state=state,
        auth_token=token,
        require_cell_probe=require_probe,
    )


def main() -> int:
    server = build_server_from_env()
    host, port = server.server_address[:2]
    print(f"XMuse Arbiter listening on http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
