from __future__ import annotations

import importlib
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
PLUGIN_PARENT = REPO_ROOT / "plugins"
sys.path.insert(0, str(PLUGIN_PARENT))


def _load_plugin_module():
    # Directory uses hyphenated Hermes plugin name `xmuse-memory-gbrain`.
    import importlib.util

    pkg_dir = PLUGIN_PARENT / "xmuse-memory-gbrain"
    init_file = pkg_dir / "__init__.py"
    spec = importlib.util.spec_from_file_location(
        "xmuse_memory_gbrain",
        init_file,
        submodule_search_locations=[str(pkg_dir)],
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["xmuse_memory_gbrain"] = mod
    spec.loader.exec_module(mod)
    return mod


class _MockGBrainState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.pages: dict[str, dict[str, Any]] = {}
        self.requests: list[dict[str, Any]] = []
        self.auth_headers: list[str | None] = []
        self.search_delay_s: float = 0.0
        self.use_sse_response: bool = False


class _MockGBrainServer:
    def __init__(self) -> None:
        self.state = _MockGBrainState()
        state = self.state

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/health":
                    body = json.dumps({"status": "ok", "engine": "postgres"}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:  # noqa: N802
                if self.path != "/mcp":
                    self.send_response(404)
                    self.end_headers()
                    return

                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                rpc = json.loads(raw.decode("utf-8"))
                params = rpc.get("params") or {}
                tool_name = params.get("name")
                arguments = params.get("arguments") or {}

                with state.lock:
                    state.requests.append(rpc)
                    state.auth_headers.append(self.headers.get("Authorization"))
                    delay = state.search_delay_s if tool_name == "search" else 0.0
                    use_sse = state.use_sse_response

                if delay > 0:
                    time.sleep(delay)

                if tool_name == "put_page":
                    slug = str(arguments["slug"])
                    content = str(arguments["content"])
                    with state.lock:
                        state.pages[slug] = {
                            "slug": slug,
                            "content": content,
                            "request_id": arguments.get("request_id"),
                        }
                    payload = {"ok": True, "slug": slug}
                elif tool_name == "search":
                    query = str(arguments.get("query", "")).lower()
                    limit = int(arguments.get("limit", 8))
                    tokens = [t for t in query.split() if len(t) >= 2]
                    hits = []
                    with state.lock:
                        for slug, page in state.pages.items():
                            text = page["content"]
                            lowered = text.lower()
                            score = sum(1 for tok in tokens if tok in lowered)
                            if score > 0 or not tokens:
                                hits.append(
                                    {
                                        "slug": slug,
                                        "title": slug.split("/")[-1],
                                        "snippet": text[:240],
                                        "score": round(min(1.0, 0.25 * max(score, 1)), 3),
                                        "source_id": "default",
                                    }
                                )
                    hits.sort(key=lambda item: (-item["score"], item["slug"]))
                    payload = {"results": hits[:limit]}
                else:
                    self.send_response(400)
                    self.end_headers()
                    return

                rpc_response = {
                    "jsonrpc": "2.0",
                    "id": rpc.get("id"),
                    "result": {
                        "content": [
                            {"type": "text", "text": json.dumps(payload, ensure_ascii=False)}
                        ]
                    },
                }

                if use_sse:
                    body = f"event: message\ndata: {json.dumps(rpc_response)}\n\n".encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    body = json.dumps(rpc_response).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._server.server_port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> "_MockGBrainServer":
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._server.shutdown()
        self._server.server_close()


def test_hermes_config_template_disables_builtin_memory_and_pins_gbrain() -> None:
    mod = _load_plugin_module()
    tmpl_path = REPO_ROOT / "config" / "hermes" / "config.yaml.tmpl"
    assert tmpl_path.is_file()
    raw = tmpl_path.read_text(encoding="utf-8")
    assert "memory_enabled: false" in raw
    assert "user_profile_enabled: false" in raw
    assert "nudge_interval: 0" in raw
    assert "provider: xmuse-memory-gbrain" in raw

    # Helper must reject any config where built-in mutable memory stays enabled.
    mod.assert_builtin_memory_disabled(
        {
            "memory": {
                "memory_enabled": False,
                "user_profile_enabled": False,
                "nudge_interval": 0,
                "provider": "xmuse-memory-gbrain",
            }
        }
    )
    with pytest.raises(ValueError, match="memory_enabled"):
        mod.assert_builtin_memory_disabled(
            {"memory": {"memory_enabled": True, "user_profile_enabled": False, "nudge_interval": 0}}
        )
    with pytest.raises(ValueError, match="user_profile_enabled"):
        mod.assert_builtin_memory_disabled(
            {"memory": {"memory_enabled": False, "user_profile_enabled": True, "nudge_interval": 0}}
        )
    with pytest.raises(ValueError, match="nudge_interval"):
        mod.assert_builtin_memory_disabled(
            {"memory": {"memory_enabled": False, "user_profile_enabled": False, "nudge_interval": 10}}
        )


def test_concurrent_web_sessions_write_and_new_session_recalls_without_conflict(
    tmp_path: Path,
) -> None:
    mod = _load_plugin_module()
    with _MockGBrainServer() as srv:
        p1 = mod.XMuseGBrainMemoryProvider(gbrain_url=srv.url, token="tok-secret-123")
        p2 = mod.XMuseGBrainMemoryProvider(gbrain_url=srv.url, token="tok-secret-123")
        p1.initialize("web-sess-alpha", hermes_home=str(tmp_path), platform="web")
        p2.initialize("web-sess-beta", hermes_home=str(tmp_path), platform="web")

        # I1: never expose raw GBrain write tools to LLM.
        assert p1.get_tool_schemas() == []
        assert p2.get_tool_schemas() == []

        t1 = threading.Thread(
            target=p1.sync_turn,
            args=("Mac Mini runs OrbStack on arm64", "Recorded OrbStack runtime preference."),
            kwargs={"session_id": "web-sess-alpha"},
        )
        t2 = threading.Thread(
            target=p2.sync_turn,
            args=("Concord uses port 17890 for MATCH DIRECT", "Recorded Concord default egress."),
            kwargs={"session_id": "web-sess-beta"},
        )
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        p1.shutdown()
        p2.shutdown()

        assert len(srv.state.pages) == 2
        assert all(hdr == "Bearer tok-secret-123" for hdr in srv.state.auth_headers)

        # New session recalls both facts via hybrid search.
        p3 = mod.XMuseGBrainMemoryProvider(gbrain_url=srv.url, token="tok-secret-123")
        p3.initialize("web-sess-gamma", hermes_home=str(tmp_path), platform="web")
        recalled_orb = p3.prefetch("OrbStack arm64", session_id="web-sess-gamma")
        assert "OrbStack" in recalled_orb
        assert p3.recall_status() is not None
        assert p3.recall_status().count >= 1

        recalled_concord = p3.prefetch("Concord 17890", session_id="web-sess-gamma")
        assert "17890" in recalled_concord
        p3.shutdown()


def test_egress_redaction_strips_secrets_before_http_calls(tmp_path: Path) -> None:
    mod = _load_plugin_module()
    with _MockGBrainServer() as srv:
        provider = mod.XMuseGBrainMemoryProvider(gbrain_url=srv.url)
        provider.initialize("sess-redact", hermes_home=str(tmp_path), platform="web")

        secret_key = "sk-proj-" + "AbCdEf1234567890XyZ987654321"
        gh_token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        provider.sync_turn(
            f"Use key {secret_key} and https://api.example.com/v1?api_key=supersecret999",
            f"Saved token {gh_token} for user",
            session_id="sess-redact",
        )
        provider.shutdown()

        assert len(srv.state.pages) == 1
        stored = next(iter(srv.state.pages.values()))["content"]
        assert secret_key not in stored
        assert gh_token not in stored
        assert "supersecret999" not in stored
        assert "[REDACTED]" in stored

        # Prefetch query must also scrub secrets before sending to GBrain.
        provider2 = mod.XMuseGBrainMemoryProvider(gbrain_url=srv.url)
        provider2.initialize("sess-redact-2", hermes_home=str(tmp_path), platform="web")
        provider2.prefetch(f"lookup {secret_key}", session_id="sess-redact-2")
        search_reqs = [r for r in srv.state.requests if r["params"]["name"] == "search"]
        assert len(search_reqs) == 1
        assert secret_key not in search_reqs[0]["params"]["arguments"]["query"]
        provider2.shutdown()


def test_prefetch_timeout_degrades_gracefully_and_resets_recall_status(tmp_path: Path) -> None:
    mod = _load_plugin_module()
    with _MockGBrainServer() as srv:
        provider = mod.XMuseGBrainMemoryProvider(gbrain_url=srv.url, prefetch_timeout_s=0.15)
        provider.initialize("sess-timeout", hermes_home=str(tmp_path), platform="web")
        provider.sync_turn("Remember titanium keyboard", "Noted titanium keyboard.", session_id="sess-timeout")
        provider.flush_pending(timeout_s=2.0)

        # First prefetch succeeds and sets recall_status.
        ok_block = provider.prefetch("titanium keyboard", session_id="sess-timeout")
        assert "titanium" in ok_block
        assert provider.recall_status() is not None

        # Slow backend exceeds prefetch timeout -> returns "" promptly and clears stale status.
        srv.state.search_delay_s = 0.5
        start = time.monotonic()
        degraded = provider.prefetch("titanium keyboard", session_id="sess-timeout")
        elapsed = time.monotonic() - start
        assert degraded == ""
        assert elapsed < 0.45
        assert provider.recall_status() is None
        provider.shutdown()


def test_sse_mcp_response_non_primary_skip_and_register_multiplexing(tmp_path: Path) -> None:
    mod = _load_plugin_module()
    with _MockGBrainServer() as srv:
        srv.state.use_sse_response = True
        registered: list[Any] = []

        class _FakeCtx:
            def register_memory_provider(self, provider: Any) -> None:
                registered.append(provider)

        mod.register(_FakeCtx())
        mod.register(_FakeCtx())
        assert len(registered) == 2
        assert registered[0] is not registered[1]

        # Non-primary agent context must skip writes.
        sub = mod.XMuseGBrainMemoryProvider(gbrain_url=srv.url)
        sub.initialize("sess-sub", hermes_home=str(tmp_path), agent_context="subagent")
        sub.sync_turn("ephemeral subagent note", "ok", session_id="sess-sub")
        sub.shutdown()
        assert len(srv.state.pages) == 0

        # Primary writes + SSE response parsing works.
        primary = mod.XMuseGBrainMemoryProvider(gbrain_url=srv.url)
        primary.initialize("sess-main", hermes_home=str(tmp_path), agent_context="primary")
        primary.sync_turn("SSE transport check alpha", "SSE works", session_id="sess-main")
        primary.flush_pending(timeout_s=2.0)
        recalled = primary.prefetch("SSE transport", session_id="sess-main")
        assert "SSE transport" in recalled
        primary.shutdown()


def test_token_file_fallback_resolution(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_plugin_module()
    tok_file = tmp_path / "writer.token"
    tok_file.write_text("gb_file_token_9876543210\n", encoding="utf-8")
    monkeypatch.delenv("XMUSE_GBRAIN_TOKEN", raising=False)
    monkeypatch.setenv("XMUSE_GBRAIN_TOKEN_FILE", str(tok_file))

    assert mod.resolve_gbrain_token() == "gb_file_token_9876543210"

    # Explicit env token wins over token file.
    monkeypatch.setenv("XMUSE_GBRAIN_TOKEN", "gb_env_override_12345")
    assert mod.resolve_gbrain_token() == "gb_env_override_12345"

