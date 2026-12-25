"""Behavior tests for XMuse Web Console proxy server (web/server.py)."""

from __future__ import annotations

import json
import socket
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "web"))
import server as web_server  # noqa: E402


class _MockUpstreamStack:
    def __init__(self, *, gbrain_token: str = "gb-tok-test", hermes_key: str = "hk-test-0123456789") -> None:
        self.gbrain_token = gbrain_token
        self.hermes_key = hermes_key
        self.gbrain_calls: list[dict[str, Any]] = []
        self.hermes_calls: list[dict[str, Any]] = []
        self.gbrain_healthy = True

        stack = self

        class GBrainHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/health":
                    code = 200 if stack.gbrain_healthy else 503
                    raw = json.dumps({"status": "ok" if stack.gbrain_healthy else "down"}).encode()
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:  # noqa: N802
                auth = self.headers.get("Authorization", "")
                if auth != f"Bearer {stack.gbrain_token}":
                    self.send_response(401)
                    self.end_headers()
                    return
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                stack.gbrain_calls.append(body)
                params = body.get("params") or {}
                tool = params.get("name")
                args = params.get("arguments") or {}
                if tool == "search":
                    # Real GBrain MCP search returns bare JSON array with `chunk_text`.
                    hits = [
                        {
                            "slug": "sessions/s-1/turn-1",
                            "title": "Mac Mini",
                            "chunk_text": f"Matched for {args.get('query', '')}",
                            "score": 0.91,
                        }
                    ]
                    resp = {
                        "jsonrpc": "2.0",
                        "id": body.get("id"),
                        "result": {"content": [{"type": "text", "text": json.dumps(hits)}]},
                    }
                    raw = json.dumps(resp).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                self.send_response(400)
                self.end_headers()

        class HermesHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _check_auth(self) -> bool:
                if self.headers.get("Authorization") != f"Bearer {stack.hermes_key}":
                    self.send_response(401)
                    self.end_headers()
                    return False
                return True

            def do_GET(self) -> None:  # noqa: N802
                if not self._check_auth():
                    return
                stack.hermes_calls.append({"method": "GET", "path": self.path})
                if self.path == "/api/sessions":
                    raw = json.dumps({"sessions": [{"id": "sess-1", "title": "测试会话"}]}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                if self.path == "/api/sessions/truncated":
                    # Claim 100 bytes but close immediately after 2 bytes to test upstream read error.
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", "100")
                    self.end_headers()
                    self.wfile.write(b"{}")
                    self.wfile.flush()
                    self.connection.shutdown(socket.SHUT_RDWR)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:  # noqa: N802
                if not self._check_auth():
                    return
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
                stack.hermes_calls.append({"method": "POST", "path": self.path, "body": payload})
                if self.path == "/api/sessions":
                    # Match exact Hermes POST /api/sessions 201 envelope.
                    raw = json.dumps(
                        {
                            "object": "hermes.session",
                            "session": {"id": "sess-created-1", "title": payload.get("title", "新对话")},
                        }
                    ).encode("utf-8")
                    self.send_response(201)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                if self.path.endswith("/chat/stream"):
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.end_headers()
                    frames = [
                        'event: run.started\ndata: {"run_id":"r1"}\n\n',
                        'event: assistant.delta\ndata: {"delta":"你好，XMuse"}\n\n',
                        'event: assistant.completed\ndata: {"content":"你好，XMuse","completed":true}\n\n',
                        'event: run.completed\ndata: {"status":"completed"}\n\n',
                        "event: done\ndata: {}\n\n",
                    ]
                    for frame in frames:
                        self.wfile.write(frame.encode("utf-8"))
                        self.wfile.flush()
                    return
                self.send_response(404)
                self.end_headers()

        self.gbrain_srv = ThreadingHTTPServer(("127.0.0.1", 0), GBrainHandler)
        self.hermes_srv = ThreadingHTTPServer(("127.0.0.1", 0), HermesHandler)
        self.gbrain_url = f"http://127.0.0.1:{self.gbrain_srv.server_port}"
        self.hermes_url = f"http://127.0.0.1:{self.hermes_srv.server_port}"
        self._threads = [
            threading.Thread(target=self.gbrain_srv.serve_forever, daemon=True),
            threading.Thread(target=self.hermes_srv.serve_forever, daemon=True),
        ]
        for t in self._threads:
            t.start()

    def close(self) -> None:
        self.gbrain_srv.shutdown()
        self.gbrain_srv.server_close()
        self.hermes_srv.shutdown()
        self.hermes_srv.server_close()


@pytest.fixture()
def web_stack(tmp_path: Path):
    upstream = _MockUpstreamStack()
    status_dir = tmp_path / "status"
    status_dir.mkdir()
    (status_dir / "maintenance-sweep-latest.json").write_text(
        json.dumps({"ok": True, "exit_code": 0, "processed": 3}), encoding="utf-8"
    )
    (status_dir / "maintenance-doctor-latest.json").write_text(
        json.dumps({"ok": True, "exit_code": 0, "status": "ok", "alert": {"level": "none"}}),
        encoding="utf-8",
    )
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(
        (REPO_ROOT / "config" / "hermes" / "config.yaml.tmpl").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    srv = web_server.create_server(
        host="127.0.0.1",
        port=0,
        hermes_url=upstream.hermes_url,
        hermes_api_key=upstream.hermes_key,
        gbrain_url=upstream.gbrain_url,
        gbrain_token=upstream.gbrain_token,
        gbrain_status_dir=status_dir,
        hermes_config_path=cfg_path,
    )
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{srv.server_port}"
    try:
        yield base, upstream, cfg_path
    finally:
        srv.shutdown()
        srv.server_close()
        upstream.close()


def test_static_assets_served_and_python_source_blocked(web_stack) -> None:
    base, _, _ = web_stack
    with urllib.request.urlopen(f"{base}/") as resp:
        assert resp.status == 200
        html = resp.read().decode("utf-8")
        assert "XMuse" in html
        assert "GBrain" in html

    with pytest.raises(urllib.error.HTTPError) as exc_info:
        urllib.request.urlopen(f"{base}/server.py")
    assert exc_info.value.code == 404


def test_hermes_sessions_create_and_sse_stream_proxy(web_stack) -> None:
    base, upstream, _ = web_stack
    with urllib.request.urlopen(f"{base}/api/sessions") as resp:
        data = json.loads(resp.read().decode("utf-8"))
    assert data["sessions"][0]["id"] == "sess-1"

    create_req = urllib.request.Request(
        f"{base}/api/sessions",
        data=json.dumps({"title": "新建测试"}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(create_req) as resp:
        assert resp.status == 201
        created = json.loads(resp.read().decode("utf-8"))
    assert created["session"]["id"] == "sess-created-1"

    req = urllib.request.Request(
        f"{base}/api/sessions/sess-1/chat/stream",
        data=json.dumps({"message": "你好"}).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "text/event-stream"},
        method="POST",
    )
    with urllib.request.urlopen(req) as resp:
        assert "text/event-stream" in resp.headers.get("Content-Type", "")
        sse_body = resp.read().decode("utf-8")
    assert "event: assistant.delta" in sse_body
    assert "event: run.completed" in sse_body
    assert "你好，XMuse" in sse_body
    assert any(c["path"] == "/api/sessions/sess-1/chat/stream" for c in upstream.hermes_calls)


def test_memory_search_redacts_secrets_and_blocks_writes(web_stack) -> None:
    base, upstream, _ = web_stack
    secret = "-".join(["sk", "proj", "0" * 24])
    query = urllib.parse.urlencode({"q": f"Mac Mini key {secret}", "limit": "5"})
    with urllib.request.urlopen(f"{base}/api/memory/search?{query}") as resp:
        data = json.loads(resp.read().decode("utf-8"))
    assert data["count"] == 1
    assert "Matched for" in data["hits"][0]["snippet"]
    assert secret not in data["query"]
    assert "[REDACTED]" in data["query"]
    assert upstream.gbrain_calls[0]["params"]["name"] == "search"

    post_req = urllib.request.Request(
        f"{base}/api/memory/search",
        data=b"{}",
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with pytest.raises(urllib.error.HTTPError) as exc_info:
        urllib.request.urlopen(post_req)
    assert exc_info.value.code == 405

    with pytest.raises(urllib.error.HTTPError) as exc_info2:
        urllib.request.urlopen(f"{base}/api/sessions-evil")
    assert exc_info2.value.code == 404


def test_memory_health_verifies_config_and_maintenance_status(web_stack) -> None:
    base, upstream, cfg_path = web_stack
    with urllib.request.urlopen(f"{base}/api/memory/health") as resp:
        assert resp.status == 200
        payload = json.loads(resp.read().decode("utf-8"))
    assert payload["healthy"] is True
    assert payload["single_writer"]["verified"] is True
    assert payload["maintenance"]["sweep"]["processed"] == 3
    assert payload["maintenance"]["doctor"]["status"] == "ok"

    # Mutate config to break I1 -> single_writer.verified must become False (no hardcoded True).
    cfg_path.write_text("memory:\n  memory_enabled: true\n", encoding="utf-8")
    with urllib.request.urlopen(f"{base}/api/memory/health") as resp:
        broken = json.loads(resp.read().decode("utf-8"))
    assert broken["single_writer"]["verified"] is False

    upstream.gbrain_healthy = False
    with pytest.raises(urllib.error.HTTPError) as exc_info:
        urllib.request.urlopen(f"{base}/api/memory/health")
    assert exc_info.value.code == 503


def test_non_sse_upstream_mid_read_error_returns_single_502(web_stack) -> None:
    base, _, _ = web_stack
    parsed = urllib.parse.urlsplit(base)
    with socket.create_connection((parsed.hostname, parsed.port), timeout=5) as sock:
        sock.sendall(b"GET /api/sessions/truncated HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        chunks = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
    raw_resp = b"".join(chunks).decode("utf-8", errors="replace")
    assert raw_resp.count("HTTP/1.0 ") + raw_resp.count("HTTP/1.1 ") == 1
    assert "502" in raw_resp.splitlines()[0]
