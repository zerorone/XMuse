#!/usr/bin/env python3
"""XMuse Web Console static server + Hermes SSE proxy + read-only GBrain recall API."""

from __future__ import annotations

import http.client
import importlib.util
import json
import mimetypes
import os
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

WEB_ROOT = Path(__file__).resolve().parent
REPO_ROOT = WEB_ROOT.parent


def _load_gbrain_modules() -> tuple[Any, Any]:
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
    return mod.GBrainHttpClient, mod.redact_for_egress, mod.resolve_gbrain_token


GBrainHttpClient, redact_for_egress, resolve_gbrain_token = _load_gbrain_modules()

_ALLOWED_HERMES_PREFIXES = ("/api/sessions", "/v1/models", "/v1/capabilities")
_MAX_BODY_BYTES = 2 * 1024 * 1024


def _is_allowed_hermes_path(path: str) -> bool:
    import posixpath

    normalized = posixpath.normpath(path)
    return any(
        normalized == prefix or normalized.startswith(f"{prefix}/")
        for prefix in _ALLOWED_HERMES_PREFIXES
    )


def _is_session_item_path(path: str) -> bool:
    import posixpath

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

    try:
        conn.request(method, target_path, body=body, headers=headers)
        upstream = conn.getresponse()
        ctype = upstream.getheader("Content-Type", "application/json")
        is_sse = "text/event-stream" in ctype.lower()

        handler.send_response(upstream.status)
        handler.send_header("Content-Type", ctype)
        handler.send_header("Cache-Control", "no-cache")
        if not is_sse:
            payload = upstream.read()
            handler.send_header("Content-Length", str(len(payload)))
            handler.end_headers()
            handler.wfile.write(payload)
            return

        handler.send_header("X-Accel-Buffering", "no")
        handler.end_headers()
        while True:
            line = upstream.readline()
            if not line:
                break
            handler.wfile.write(line)
            handler.wfile.flush()
    except OSError as exc:
        err = json.dumps(
            {"error": "hermes_upstream_unreachable", "detail": str(exc)}, ensure_ascii=False
        ).encode("utf-8")
        handler.send_response(502)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(err)))
        handler.end_headers()
        handler.wfile.write(err)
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
    gbrain_data_dir: Path | None = None,
    web_root: Path = WEB_ROOT,
) -> ThreadingHTTPServer:
    resolved_hermes = (
        hermes_url if hermes_url is not None else os.environ.get("XMUSE_HERMES_API_URL", "http://xmuse-core:8642")
    ).rstrip("/")
    resolved_api_key = (
        hermes_api_key if hermes_api_key is not None else os.environ.get("API_SERVER_KEY", "")
    ).strip()
    resolved_gbrain = (
        gbrain_url if gbrain_url is not None else os.environ.get("XMUSE_GBRAIN_URL", "http://xmuse-gbrain:3131")
    ).rstrip("/")
    resolved_gbrain_token = resolve_gbrain_token(gbrain_token)
    resolved_data_dir = (
        gbrain_data_dir
        if gbrain_data_dir is not None
        else Path(os.environ.get("GBRAIN_DATA_DIR", "/data/gbrain"))
    )
    gbrain_client = GBrainHttpClient(resolved_gbrain, token=resolved_gbrain_token)
    static_root = web_root.resolve()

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
                try:
                    live = gbrain_client.health(timeout_s=3.0)
                    healthy = True
                except Exception as exc:
                    live = {"status": "unreachable", "detail": str(exc)}
                    healthy = False
                self._send_json(
                    200 if healthy else 503,
                    {
                        "healthy": healthy,
                        "gbrain": live,
                        "builtin_memory_disabled": True,
                        "provider": "xmuse-memory-gbrain",
                        "maintenance": {
                            "sweep": _read_json_file(resolved_data_dir / "maintenance-sweep-latest.json"),
                            "doctor": _read_json_file(resolved_data_dir / "maintenance-doctor-latest.json"),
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
                    hits = gbrain_client.search(scrubbed, limit=limit, timeout_s=8.0)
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

            if _is_allowed_hermes_path(path):
                _proxy_hermes_request(
                    self,
                    hermes_url=resolved_hermes,
                    api_key=resolved_api_key,
                    method="GET",
                    target_path=self.path,
                )
                return

            self._serve_static(path)

        def do_POST(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlsplit(self.path)
            if _is_allowed_hermes_path(parsed.path):
                body = self._read_body()
                if body is None:
                    return
                _proxy_hermes_request(
                    self,
                    hermes_url=resolved_hermes,
                    api_key=resolved_api_key,
                    method="POST",
                    target_path=self.path,
                    body=body,
                )
                return
            self._send_json(405, {"error": "method_not_allowed"})

        def do_PATCH(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlsplit(self.path)
            if _is_session_item_path(parsed.path):
                body = self._read_body()
                if body is None:
                    return
                _proxy_hermes_request(
                    self,
                    hermes_url=resolved_hermes,
                    api_key=resolved_api_key,
                    method="PATCH",
                    target_path=self.path,
                    body=body,
                )
                return
            self._send_json(405, {"error": "method_not_allowed"})

        def do_DELETE(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlsplit(self.path)
            if _is_session_item_path(parsed.path):
                _proxy_hermes_request(
                    self,
                    hermes_url=resolved_hermes,
                    api_key=resolved_api_key,
                    method="DELETE",
                    target_path=self.path,
                )
                return
            self._send_json(405, {"error": "method_not_allowed"})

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
