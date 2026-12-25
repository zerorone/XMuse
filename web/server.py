#!/usr/bin/env python3
"""XMuse Web Console static server + Hermes SSE proxy + read-only GBrain recall API."""

from __future__ import annotations

import http.client
import importlib.util
import json
import mimetypes
import os
import posixpath
import select
import socket
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

WEB_ROOT = Path(__file__).resolve().parent
REPO_ROOT = WEB_ROOT.parent


def _load_gbrain_modules() -> tuple[Any, Any, Any, Any, Any]:
    pkg_dir = Path(
        os.environ.get("XMUSE_MEMORY_PLUGIN_DIR", str(REPO_ROOT / "plugins" / "xmuse-memory-gbrain"))
    )
    if not pkg_dir.is_dir():
        alt = Path("/opt/hermes/plugins/memory/xmuse-memory-gbrain")
        if alt.is_dir():
            pkg_dir = alt
    spec = importlib.util.spec_from_file_location(
        "xmuse_memory_gbrain",
        pkg_dir / "__init__.py",
        submodule_search_locations=[str(pkg_dir)],
    )
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load xmuse-memory-gbrain from {pkg_dir}")
    mod = sys.modules.get("xmuse_memory_gbrain")
    if mod is None:
        mod = importlib.util.module_from_spec(spec)
        sys.modules["xmuse_memory_gbrain"] = mod
        spec.loader.exec_module(mod)
    return (
        mod.GBrainHttpClient,
        mod.redact_for_egress,
        mod.resolve_gbrain_token,
        mod.load_yaml_mapping,
        mod.assert_builtin_memory_disabled,
    )


(
    GBrainHttpClient,
    redact_for_egress,
    resolve_gbrain_token,
    load_yaml_mapping,
    assert_builtin_memory_disabled,
) = _load_gbrain_modules()

_ALLOWED_HERMES_PREFIXES = ("/api/sessions", "/v1/models", "/v1/capabilities")
_ALLOWED_VAULT_PREFIXES = (
    "/api/vault/cards",
    "/api/vault/approvals",
    "/api/vault/grants",
    "/api/vault/audit",
)
_ALLOWED_BROWSER_PREFIXES = ("/api/browser/cells",)
_ALLOWED_EGRESS_PREFIXES = (
    "/api/egress/status",
    "/api/egress/slots",
    "/api/egress/subscription",
)
_MAX_BODY_BYTES = 2 * 1024 * 1024


def _is_allowed_prefix(path: str, prefixes: tuple[str, ...]) -> bool:
    normalized = posixpath.normpath(path)
    return any(
        normalized == prefix or normalized.startswith(f"{prefix}/")
        for prefix in prefixes
    )


def _is_allowed_hermes_path(path: str) -> bool:
    return _is_allowed_prefix(path, _ALLOWED_HERMES_PREFIXES)


def _is_allowed_vault_path(path: str) -> bool:
    return _is_allowed_prefix(path, _ALLOWED_VAULT_PREFIXES)


def _is_allowed_browser_path(path: str) -> bool:
    return _is_allowed_prefix(path, _ALLOWED_BROWSER_PREFIXES)


def _is_allowed_egress_path(path: str) -> bool:
    return _is_allowed_prefix(path, _ALLOWED_EGRESS_PREFIXES)


def _rewrite_upstream_path(raw_path: str, *, strip_prefix: str, upstream_prefix: str = "") -> str:
    parsed = urllib.parse.urlsplit(raw_path)
    normalized = posixpath.normpath(parsed.path)
    suffix = normalized[len(strip_prefix) :]
    target = f"{upstream_prefix}{suffix}" if upstream_prefix else (suffix or "/")
    if parsed.query:
        target = f"{target}?{parsed.query}"
    return target


def _vault_upstream_path(raw_path: str) -> str:
    return _rewrite_upstream_path(raw_path, strip_prefix="/api/vault", upstream_prefix="/admin")


def _browser_upstream_path(raw_path: str) -> str:
    return _rewrite_upstream_path(raw_path, strip_prefix="/api/browser")


def _egress_upstream_path(raw_path: str) -> str:
    return _rewrite_upstream_path(raw_path, strip_prefix="/api")


def _resolve_arbiter_token(explicit_token: str | None) -> str:
    return _resolve_secret_env_or_file(
        explicit_token, "XMUSE_ARBITER_TOKEN", "XMUSE_ARBITER_TOKEN_FILE"
    )


def _resolve_concord_rpc_secret(explicit_secret: str | None) -> str:
    return _resolve_secret_env_or_file(
        explicit_secret, "CONCORD_RPC_SECRET", "CONCORD_RPC_SECRET_FILE"
    )


def _resolve_secret_env_or_file(explicit: str | None, env_var: str, file_env_var: str) -> str:
    if explicit is not None:
        return explicit.strip()
    env_val = os.environ.get(env_var, "").strip()
    if env_val:
        return env_val
    path_val = os.environ.get(file_env_var, "").strip()
    if path_val:
        try:
            return Path(path_val).read_text(encoding="utf-8").strip()
        except OSError:
            return ""
    return ""


def _resolve_vault_admin_token(explicit_token: str | None) -> str:
    return _resolve_secret_env_or_file(
        explicit_token, "XMUSE_VAULT_ADMIN_TOKEN", "XMUSE_VAULT_ADMIN_TOKEN_FILE"
    )


def _forwarded_headers(handler: BaseHTTPRequestHandler) -> dict[str, str]:
    host = (handler.headers.get("Host") or "").strip()
    if not host:
        return {}
    proto = (handler.headers.get("X-Forwarded-Proto") or "http").split(",")[0].strip().lower()
    return {"X-Forwarded-Host": host, "X-Forwarded-Proto": proto}


def _tunnel_ws_upstream(
    handler: BaseHTTPRequestHandler,
    *,
    base_url: str,
    bearer_token: str,
    target_path: str,
    error_code: str = "arbiter_upstream_unreachable",
) -> None:
    parsed = urllib.parse.urlsplit(base_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        upstream_sock = socket.create_connection((host, port), timeout=10)
    except OSError as exc:
        err = json.dumps({"error": error_code, "detail": str(exc)}, ensure_ascii=False).encode("utf-8")
        handler.send_response(502)
        handler.send_header("Content-Type", "application/json; charset=utf-8")
        handler.send_header("Content-Length", str(len(err)))
        handler.end_headers()
        handler.wfile.write(err)
        return

    try:
        req_lines = [f"GET {target_path} HTTP/1.1", f"Host: {host}:{port}"]
        if bearer_token:
            req_lines.append(f"Authorization: Bearer {bearer_token}")
        for k, v in handler.headers.items():
            kl = k.lower()
            if kl in ("host", "authorization", "x-forwarded-host", "x-forwarded-proto"):
                continue
            req_lines.append(f"{k}: {v}")
        req_lines.extend(f"{key}: {value}" for key, value in _forwarded_headers(handler).items())
        upstream_sock.sendall(("\r\n".join(req_lines) + "\r\n\r\n").encode("iso-8859-1", errors="ignore"))

        # HTTP 解析器可能已预读首帧，select 只能看到仍在内核缓冲区的字节。
        client_sock = handler.connection
        client_sock.setblocking(False)
        buffered = handler.rfile.peek(1)
        client_sock.settimeout(None)
        if buffered:
            upstream_sock.sendall(handler.rfile.read(len(buffered)))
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


def _proxy_json_upstream(
    handler: BaseHTTPRequestHandler,
    *,
    base_url: str,
    bearer_token: str,
    method: str,
    target_path: str,
    body: bytes | None = None,
    error_code: str = "vault_upstream_unreachable",
    timeout_s: float = 15.0,
) -> None:
    if method == "GET" and (handler.headers.get("Upgrade") or "").strip().lower() == "websocket":
        _tunnel_ws_upstream(
            handler,
            base_url=base_url,
            bearer_token=bearer_token,
            target_path=target_path,
            error_code=error_code,
        )
        return
    parsed = urllib.parse.urlsplit(base_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    conn_cls = (
        http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    )
    conn = conn_cls(host, port, timeout=timeout_s)
    headers = {"Accept": handler.headers.get("Accept", "application/json"), **_forwarded_headers(handler)}
    if body is not None:
        headers["Content-Type"] = "application/json; charset=utf-8"
        headers["Content-Length"] = str(len(body))
    if bearer_token:
        headers["Authorization"] = f"Bearer {bearer_token}"
    try:
        conn.request(method, target_path, body=body, headers=headers)
        upstream = conn.getresponse()
        payload = upstream.read()
        ctype = upstream.getheader("Content-Type", "application/json; charset=utf-8")
        handler.send_response(upstream.status)
        handler.send_header("Content-Type", ctype)
        handler.send_header("Cache-Control", "no-store")
        interactive_hdr = upstream.getheader("X-XMuse-Interactive")
        if interactive_hdr is not None:
            handler.send_header("X-XMuse-Interactive", interactive_hdr)
        if upstream.status == 426 and upstream.getheader("Upgrade"):
            handler.send_header("Upgrade", upstream.getheader("Upgrade"))
        handler.send_header("Content-Length", str(len(payload)))
        handler.end_headers()
        handler.wfile.write(payload)
    except (OSError, http.client.HTTPException) as exc:
        err = json.dumps({"error": error_code, "detail": str(exc)}, ensure_ascii=False).encode(
            "utf-8"
        )
        handler.send_response(502)
        handler.send_header("Content-Type", "application/json; charset=utf-8")
        handler.send_header("Cache-Control", "no-store")
        handler.send_header("Content-Length", str(len(err)))
        handler.end_headers()
        handler.wfile.write(err)
    finally:
        conn.close()


def _is_session_item_path(path: str) -> bool:
    normalized = posixpath.normpath(path)
    return normalized.startswith("/api/sessions/") and len(normalized) > len("/api/sessions/")


def _read_json_file(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def _resolve_api_key(explicit_key: str | None) -> str:
    return _resolve_secret_env_or_file(explicit_key, "API_SERVER_KEY", "API_SERVER_KEY_FILE")


def _check_single_writer_config(hermes_config_path: Path | None) -> dict[str, Any]:
    if hermes_config_path is None or not hermes_config_path.is_file():
        return {"verified": None, "provider": "xmuse-memory-gbrain"}
    try:
        cfg = load_yaml_mapping(hermes_config_path.read_text(encoding="utf-8"))
        assert_builtin_memory_disabled(cfg)
        return {"verified": True, "provider": cfg.get("memory", {}).get("provider")}
    except Exception as exc:
        return {"verified": False, "error": str(exc)}


def _proxy_hermes_request(
    handler: BaseHTTPRequestHandler,
    *,
    hermes_url: str,
    api_key: str,
    method: str,
    target_path: str,
    body: bytes | None = None,
) -> None:
    parsed = urllib.parse.urlsplit(hermes_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    conn_cls = (
        http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    )
    conn = conn_cls(host, port, timeout=120)
    headers: dict[str, str] = {"Accept": handler.headers.get("Accept", "application/json")}
    if body is not None:
        headers["Content-Type"] = handler.headers.get("Content-Type", "application/json")
        headers["Content-Length"] = str(len(body))
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    headers_sent = False
    is_sse = False
    try:
        conn.request(method, target_path, body=body, headers=headers)
        upstream = conn.getresponse()
        ctype = upstream.getheader("Content-Type", "application/json")
        is_sse = "text/event-stream" in ctype.lower()

        if not is_sse:
            # Buffer complete upstream body before committing HTTP status line to prevent double responses.
            payload = upstream.read()
            handler.send_response(upstream.status)
            handler.send_header("Content-Type", ctype)
            handler.send_header("Cache-Control", "no-cache")
            handler.send_header("Content-Length", str(len(payload)))
            handler.end_headers()
            headers_sent = True
            handler.wfile.write(payload)
            return

        handler.send_response(upstream.status)
        handler.send_header("Content-Type", ctype)
        handler.send_header("Cache-Control", "no-cache")
        handler.send_header("X-Accel-Buffering", "no")
        handler.end_headers()
        headers_sent = True
        while True:
            line = upstream.readline()
            if not line:
                break
            handler.wfile.write(line)
            handler.wfile.flush()
    except (OSError, http.client.HTTPException) as exc:
        if not headers_sent:
            err = json.dumps(
                {"error": "hermes_upstream_unreachable", "detail": str(exc)}, ensure_ascii=False
            ).encode("utf-8")
            handler.send_response(502)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", str(len(err)))
            handler.end_headers()
            handler.wfile.write(err)
        elif is_sse:
            try:
                err_frame = (
                    f"event: error\ndata: {json.dumps({'message': str(exc)}, ensure_ascii=False)}\n\n"
                ).encode("utf-8")
                handler.wfile.write(err_frame)
                handler.wfile.flush()
            except OSError:
                pass
    finally:
        conn.close()


def create_server(
    *,
    host: str = "0.0.0.0",
    port: int = 8080,
    hermes_url: str | None = None,
    hermes_api_key: str | None = None,
    gbrain_url: str | None = None,
    gbrain_token: str | None = None,
    gbrain_status_dir: Path | None = None,
    hermes_config_path: Path | None = None,
    token_proxy_url: str | None = None,
    vault_admin_token: str | None = None,
    arbiter_url: str | None = None,
    arbiter_token: str | None = None,
    concord_url: str | None = None,
    concord_secret: str | None = None,
    web_root: Path = WEB_ROOT,
) -> ThreadingHTTPServer:
    resolved_hermes = (
        hermes_url if hermes_url is not None else os.environ.get("XMUSE_HERMES_API_URL", "http://xmuse-core:8642")
    ).rstrip("/")
    resolved_gbrain = (
        gbrain_url if gbrain_url is not None else os.environ.get("XMUSE_GBRAIN_URL", "http://xmuse-gbrain:3131")
    ).rstrip("/")
    resolved_token_proxy = (
        token_proxy_url
        if token_proxy_url is not None
        else os.environ.get("XMUSE_TOKEN_PROXY_URL", "http://xmuse-token-proxy:8650")
    ).rstrip("/")
    resolved_arbiter = (
        arbiter_url
        if arbiter_url is not None
        else os.environ.get("XMUSE_ARBITER_URL", "http://xmuse-arbiter:8660")
    ).rstrip("/")
    resolved_concord = (
        concord_url
        if concord_url is not None
        else os.environ.get("XMUSE_CONCORD_RPC_URL", "http://xmuse-concord:9090")
    ).rstrip("/")
    resolved_status_dir = (
        gbrain_status_dir
        if gbrain_status_dir is not None
        else Path(os.environ.get("XMUSE_GBRAIN_STATUS_DIR", "/data/gbrain-status"))
    )
    resolved_hermes_cfg = (
        hermes_config_path
        if hermes_config_path is not None
        else (
            Path(os.environ["XMUSE_HERMES_CONFIG_PATH"])
            if os.environ.get("XMUSE_HERMES_CONFIG_PATH")
            else None
        )
    )
    static_root = web_root.resolve()

    def _get_gbrain_client() -> Any:
        return GBrainHttpClient(resolved_gbrain, token=resolve_gbrain_token(gbrain_token))

    def _get_api_key() -> str:
        return _resolve_api_key(hermes_api_key)

    def _get_vault_admin_token() -> str:
        return _resolve_vault_admin_token(vault_admin_token)

    def _get_arbiter_token() -> str:
        return _resolve_arbiter_token(arbiter_token)

    def _get_concord_secret() -> str:
        return _resolve_concord_rpc_secret(concord_secret)

    class ConsoleHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _serve_static(self, req_path: str) -> None:
            rel = "index.html" if req_path in ("", "/") else req_path.lstrip("/")
            if rel.endswith(".py") or rel.startswith("."):
                self._send_json(404, {"error": "not_found"})
                return
            candidate = (static_root / rel).resolve()
            if not candidate.is_relative_to(static_root) or not candidate.is_file():
                self._send_json(404, {"error": "not_found"})
                return
            mime, _ = mimetypes.guess_type(str(candidate))
            content_type = mime or "application/octet-stream"
            if content_type.startswith("text/") or content_type in (
                "application/javascript",
                "application/json",
                "image/svg+xml",
            ):
                content_type = f"{content_type}; charset=utf-8"
            body = candidate.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_body(self) -> bytes | None:
            raw_len = self.headers.get("Content-Length", "0")
            try:
                length = int(raw_len)
            except ValueError:
                self._send_json(400, {"error": "invalid_content_length"})
                return None
            if length < 0 or length > _MAX_BODY_BYTES:
                self._send_json(413, {"error": "payload_too_large"})
                return None
            return self.rfile.read(length) if length > 0 else b""

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            if path == "/health":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "service": "xmuse-web",
                        "single_writer": "xmuse-memory-gbrain",
                    },
                )
                return

            if path == "/api/memory/health":
                client = _get_gbrain_client()
                try:
                    live = client.health(timeout_s=3.0)
                    healthy = True
                except Exception as exc:
                    live = {"status": "unreachable", "detail": str(exc)}
                    healthy = False
                i1_check = _check_single_writer_config(resolved_hermes_cfg)
                self._send_json(
                    200 if healthy else 503,
                    {
                        "healthy": healthy,
                        "gbrain": live,
                        "single_writer": i1_check,
                        "maintenance": {
                            "sweep": _read_json_file(
                                resolved_status_dir / "maintenance-sweep-latest.json"
                            ),
                            "doctor": _read_json_file(
                                resolved_status_dir / "maintenance-doctor-latest.json"
                            ),
                        },
                    },
                )
                return

            if path == "/api/memory/search":
                qs = urllib.parse.parse_qs(parsed.query)
                raw_q = (qs.get("q") or [""])[0].strip()
                try:
                    limit = max(1, min(20, int((qs.get("limit") or ["8"])[0])))
                except ValueError:
                    limit = 8
                if not raw_q:
                    self._send_json(200, {"query": "", "hits": [], "count": 0})
                    return
                scrubbed = redact_for_egress(raw_q, urls=True)
                try:
                    hits = _get_gbrain_client().search(scrubbed, limit=limit, timeout_s=8.0)
                except Exception as exc:
                    self._send_json(
                        502,
                        {"error": "gbrain_search_failed", "detail": str(exc), "hits": [], "count": 0},
                    )
                    return
                self._send_json(
                    200,
                    {
                        "query": scrubbed,
                        "hits": [h.to_dict() for h in hits],
                        "count": len(hits),
                    },
                )
                return

            if path == "/api/vault/health":
                _proxy_json_upstream(
                    self,
                    base_url=resolved_token_proxy,
                    bearer_token="",
                    method="GET",
                    target_path="/health",
                )
                return

            if _is_allowed_vault_path(path):
                _proxy_json_upstream(
                    self,
                    base_url=resolved_token_proxy,
                    bearer_token=_get_vault_admin_token(),
                    method="GET",
                    target_path=_vault_upstream_path(self.path),
                )
                return

            if path == "/api/browser/health":
                _proxy_json_upstream(
                    self,
                    base_url=resolved_arbiter,
                    bearer_token="",
                    method="GET",
                    target_path="/health",
                    error_code="arbiter_upstream_unreachable",
                )
                return

            if _is_allowed_browser_path(path):
                _proxy_json_upstream(
                    self,
                    base_url=resolved_arbiter,
                    bearer_token=_get_arbiter_token(),
                    method="GET",
                    target_path=_browser_upstream_path(self.path),
                    error_code="arbiter_upstream_unreachable",
                )
                return

            if path == "/api/egress/health":
                _proxy_json_upstream(
                    self,
                    base_url=resolved_concord,
                    bearer_token="",
                    method="GET",
                    target_path="/health",
                    error_code="concord_upstream_unreachable",
                )
                return

            if _is_allowed_egress_path(path):
                _proxy_json_upstream(
                    self,
                    base_url=resolved_concord,
                    bearer_token=_get_concord_secret(),
                    method="GET",
                    target_path=_egress_upstream_path(self.path),
                    error_code="concord_upstream_unreachable",
                    timeout_s=20.0,
                )
                return

            if _is_allowed_hermes_path(path):
                _proxy_hermes_request(
                    self,
                    hermes_url=resolved_hermes,
                    api_key=_get_api_key(),
                    method="GET",
                    target_path=self.path,
                )
                return

            self._serve_static(path)

        def do_POST(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlsplit(self.path)
            if _is_allowed_egress_path(parsed.path):
                body = self._read_body()
                if body is None:
                    return
                _proxy_json_upstream(
                    self,
                    base_url=resolved_concord,
                    bearer_token=_get_concord_secret(),
                    method="POST",
                    target_path=_egress_upstream_path(self.path),
                    body=body,
                    error_code="concord_upstream_unreachable",
                    timeout_s=20.0,
                )
                return
            if _is_allowed_browser_path(parsed.path):
                body = self._read_body()
                if body is None:
                    return
                _proxy_json_upstream(
                    self,
                    base_url=resolved_arbiter,
                    bearer_token=_get_arbiter_token(),
                    method="POST",
                    target_path=_browser_upstream_path(self.path),
                    body=body,
                    error_code="arbiter_upstream_unreachable",
                )
                return
            if _is_allowed_vault_path(parsed.path):
                body = self._read_body()
                if body is None:
                    return
                _proxy_json_upstream(
                    self,
                    base_url=resolved_token_proxy,
                    bearer_token=_get_vault_admin_token(),
                    method="POST",
                    target_path=_vault_upstream_path(self.path),
                    body=body,
                )
                return
            if _is_allowed_hermes_path(parsed.path):
                body = self._read_body()
                if body is None:
                    return
                _proxy_hermes_request(
                    self,
                    hermes_url=resolved_hermes,
                    api_key=_get_api_key(),
                    method="POST",
                    target_path=self.path,
                    body=body,
                )
                return
            self._send_json(405, {"error": "method_not_allowed"})

        def _proxy_session_mutation(self, method: str, *, with_body: bool) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            if _is_allowed_browser_path(parsed.path):
                body = self._read_body() if with_body else None
                if with_body and body is None:
                    return
                _proxy_json_upstream(
                    self,
                    base_url=resolved_arbiter,
                    bearer_token=_get_arbiter_token(),
                    method=method,
                    target_path=_browser_upstream_path(self.path),
                    body=body,
                    error_code="arbiter_upstream_unreachable",
                )
                return
            if _is_allowed_vault_path(parsed.path):
                body = self._read_body() if with_body else None
                if with_body and body is None:
                    return
                _proxy_json_upstream(
                    self,
                    base_url=resolved_token_proxy,
                    bearer_token=_get_vault_admin_token(),
                    method=method,
                    target_path=_vault_upstream_path(self.path),
                    body=body,
                )
                return
            if not _is_session_item_path(parsed.path):
                self._send_json(405, {"error": "method_not_allowed"})
                return
            body = self._read_body() if with_body else None
            if with_body and body is None:
                return
            _proxy_hermes_request(
                self,
                hermes_url=resolved_hermes,
                api_key=_get_api_key(),
                method=method,
                target_path=self.path,
                body=body,
            )

        def do_PATCH(self) -> None:  # noqa: N802
            self._proxy_session_mutation("PATCH", with_body=True)

        def do_DELETE(self) -> None:  # noqa: N802
            self._proxy_session_mutation("DELETE", with_body=False)

    return ThreadingHTTPServer((host, port), ConsoleHandler)


def main() -> int:
    host = os.environ.get("XMUSE_WEB_HOST", "0.0.0.0")
    port = int(os.environ.get("XMUSE_WEB_PORT_INTERNAL", "8080"))
    server = create_server(host=host, port=port)
    print(f"XMuse Web Console listening on http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
