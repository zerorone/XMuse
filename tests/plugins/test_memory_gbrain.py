"""Contract & behavior tests for xmuse-memory-gbrain Hermes MemoryProvider plugin."""

from __future__ import annotations

import importlib.util
import json
import sys
import threading
import time
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
PLUGIN_DIR = REPO_ROOT / "plugins" / "xmuse-memory-gbrain"
CONFIG_TMPL = REPO_ROOT / "config" / "hermes" / "config.yaml.tmpl"


def _load_plugin_module() -> Any:
    spec = importlib.util.spec_from_file_location(
        "xmuse_memory_gbrain",
        PLUGIN_DIR / "__init__.py",
        submodule_search_locations=[str(PLUGIN_DIR)],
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
        self.auth_headers: list[str] = []
        self.search_delay_s: float = 0.0
        self.use_sse_response: bool = False


def _make_mock_handler(state: _MockGBrainState) -> type[BaseHTTPRequestHandler]:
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
            req = json.loads(raw.decode("utf-8"))
            rpc_id = req.get("id")
            params = req.get("params") or {}
            tool_name = params.get("name")
            arguments = params.get("arguments") or {}

            with state.lock:
                state.requests.append(req)
                state.auth_headers.append(self.headers.get("Authorization", ""))
                delay = state.search_delay_s
                use_sse = state.use_sse_response

            if tool_name == "put_page":
                slug = str(arguments["slug"])
                with state.lock:
                    state.pages[slug] = {
                        "slug": slug,
                        "content": str(arguments["content"]),
                        "request_id": arguments.get("request_id"),
                    }
                rpc_result: Any = {"ok": True, "slug": slug}
            elif tool_name == "search":
                if delay > 0:
                    time.sleep(delay)
                query = str(arguments.get("query", "")).lower()
                terms = [t for t in query.split() if len(t) >= 2]
                limit = int(arguments.get("limit", 8))
                # Match real GBrain MCP search contract: bare JSON array with `chunk_text`.
                hits = []
                with state.lock:
                    for page in state.pages.values():
                        text = page["content"]
                        lowered = text.lower()
                        matched = sum(1 for t in terms if t in lowered)
                        if matched > 0:
                            hits.append(
                                {
                                    "slug": page["slug"],
                                    "title": page["slug"].rsplit("/", 1)[-1],
                                    "chunk_text": text[:280],
                                    "score": round(min(0.99, 0.4 + matched * 0.2), 3),
                                    "source_id": "default",
                                }
                            )
                hits.sort(key=lambda h: h["score"], reverse=True)
                rpc_result = hits[:limit]
            else:
                self.send_response(400)
                self.end_headers()
                return

            payload = {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "content": [
                        {"type": "text", "text": json.dumps(rpc_result, ensure_ascii=False)}
                    ]
                },
            }
            if use_sse:
                body = f"event: message\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n".encode("utf-8")
                ctype = "text/event-stream"
            else:
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                ctype = "application/json"

            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


class _MockGBrainServer:
    def __init__(self) -> None:
        self.state = _MockGBrainState()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _make_mock_handler(self.state))
        self.url = f"http://127.0.0.1:{self.httpd.server_port}"
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self) -> "_MockGBrainServer":
        self._thread.start()
        return self

    def __exit__(self, *_: Any) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self._thread.join(timeout=2.0)


def test_config_template_disables_builtin_memory_and_enforces_single_provider() -> None:
    mod = _load_plugin_module()
    parsed = mod.load_yaml_mapping(CONFIG_TMPL.read_text(encoding="utf-8"))
    mod.assert_builtin_memory_disabled(parsed)
    assert parsed["memory"]["provider"] == "xmuse-memory-gbrain"
    assert parsed["memory"]["gbrain"]["prefetch_timeout_s"] == 8.0

    with pytest.raises(ValueError, match="memory_enabled"):
        mod.assert_builtin_memory_disabled(
            {"memory": {"memory_enabled": True, "user_profile_enabled": False, "nudge_interval": 0, "provider": "xmuse-memory-gbrain"}}
        )
    with pytest.raises(ValueError, match="user_profile_enabled"):
        mod.assert_builtin_memory_disabled(
            {"memory": {"memory_enabled": False, "user_profile_enabled": True, "nudge_interval": 0, "provider": "xmuse-memory-gbrain"}}
        )
    with pytest.raises(ValueError, match="nudge_interval"):
        mod.assert_builtin_memory_disabled(
            {"memory": {"memory_enabled": False, "user_profile_enabled": False, "nudge_interval": 5, "provider": "xmuse-memory-gbrain"}}
        )
    with pytest.raises(ValueError, match="provider"):
        mod.assert_builtin_memory_disabled(
            {"memory": {"memory_enabled": False, "user_profile_enabled": False, "nudge_interval": 0}}
        )
    with pytest.raises(ValueError, match="provider"):
        mod.assert_builtin_memory_disabled(
            {"memory": {"memory_enabled": False, "user_profile_enabled": False, "nudge_interval": 0, "provider": "other-provider"}}
        )


def test_concurrent_sessions_write_and_cross_session_recall_with_real_gbrain_shape(tmp_path: Path) -> None:
    mod = _load_plugin_module()
    with _MockGBrainServer() as srv:
        p1 = mod.XMuseGBrainMemoryProvider(gbrain_url=srv.url, token="tok-secret-123")
        p2 = mod.XMuseGBrainMemoryProvider(gbrain_url=srv.url, token="tok-secret-123")
        p1.initialize("web-sess-alpha", hermes_home=str(tmp_path), platform="web")
        p2.initialize("web-sess-beta", hermes_home=str(tmp_path), platform="web")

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

        p3 = mod.XMuseGBrainMemoryProvider(gbrain_url=srv.url, token="tok-secret-123")
        p3.initialize("web-sess-gamma", hermes_home=str(tmp_path), platform="web")
        recalled_orb = p3.prefetch("OrbStack arm64", session_id="web-sess-gamma")
        assert "OrbStack" in recalled_orb
        assert p3.recall_status() is not None
        assert p3.recall_status().count >= 1

        recalled_concord = p3.prefetch("Concord 17890", session_id="web-sess-gamma")
        assert "17890" in recalled_concord
        p3.shutdown()


def test_egress_redaction_delegates_to_hermes_and_fallback_strips_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = _load_plugin_module()
    with _MockGBrainServer() as srv:
        # 1. Verify stdlib fallback redaction when Hermes agent.redact is absent.
        provider = mod.XMuseGBrainMemoryProvider(gbrain_url=srv.url)
        provider.initialize("sess-redact", hermes_home=str(tmp_path), platform="web")

        secret_key = "-".join(["sk", "proj", "0" * 24])
        gh_token = "_".join(["ghp", "a" * 36])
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

        # 2. Verify delegation to Hermes agent.redact.redact_for_egress when available.
        delegated_calls: list[tuple[str, bool]] = []
        fake_agent_pkg = types.ModuleType("agent")
        fake_redact_mod = types.ModuleType("agent.redact")

        def _fake_hermes_redact(text: str, *, urls: bool = True) -> str:
            delegated_calls.append((text, urls))
            return text.replace("CUSTOM_MARKER", "[HERMES_SCRUBBED]")

        fake_redact_mod.redact_for_egress = _fake_hermes_redact  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "agent", fake_agent_pkg)
        monkeypatch.setitem(sys.modules, "agent.redact", fake_redact_mod)

        provider2 = mod.XMuseGBrainMemoryProvider(gbrain_url=srv.url)
        provider2.initialize("sess-redact-2", hermes_home=str(tmp_path), platform="web")
        provider2.prefetch("lookup CUSTOM_MARKER", session_id="sess-redact-2")
        assert any("CUSTOM_MARKER" in c[0] and c[1] is True for c in delegated_calls)
        search_reqs = [r for r in srv.state.requests if r["params"]["name"] == "search"]
        assert "[HERMES_SCRUBBED]" in search_reqs[-1]["params"]["arguments"]["query"]
        provider2.shutdown()


def test_prefetch_timeout_cap_and_graceful_degradation(tmp_path: Path) -> None:
    mod = _load_plugin_module()
    # Timeout cap must clamp excessive values to <= 8.0s.
    clamped = mod.XMuseGBrainMemoryProvider(gbrain_url="http://127.0.0.1:1", prefetch_timeout_s=30.0)
    assert clamped._prefetch_timeout_s == 8.0

    with _MockGBrainServer() as srv:
        provider = mod.XMuseGBrainMemoryProvider(gbrain_url=srv.url, prefetch_timeout_s=0.15)
        provider.initialize("sess-timeout", hermes_home=str(tmp_path), platform="web")
        provider.sync_turn("Remember titanium keyboard", "Noted titanium keyboard.", session_id="sess-timeout")

        ok_block = provider.prefetch("titanium keyboard", session_id="sess-timeout")
        assert "titanium" in ok_block
        assert provider.recall_status() is not None

        srv.state.search_delay_s = 0.5
        start = time.monotonic()
        degraded = provider.prefetch("titanium keyboard", session_id="sess-timeout")
        elapsed = time.monotonic() - start
        assert degraded == ""
        assert elapsed < 0.45
        assert provider.recall_status() is None
        provider.shutdown()


def test_non_primary_contexts_skip_writes_and_profiles_isolate_data(tmp_path: Path) -> None:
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

        # Non-primary contexts (subagent, cron, flush) must never write to long-term memory.
        for ctx_name in ("subagent", "cron", "flush"):
            p_skip = mod.XMuseGBrainMemoryProvider(gbrain_url=srv.url)
            p_skip.initialize(f"sess-{ctx_name}", hermes_home=str(tmp_path / "pA"), agent_context=ctx_name)
            p_skip.sync_turn(f"ephemeral {ctx_name} note", "ok", session_id=f"sess-{ctx_name}")
            p_skip.shutdown()
        assert len(srv.state.pages) == 0

        # Two distinct hermes_home profiles isolate writes and recall scope + read config.yaml.
        home_a = tmp_path / "profile-a"
        home_b = tmp_path / "profile-b"
        home_a.mkdir()
        home_b.mkdir()
        cfg_text = CONFIG_TMPL.read_text(encoding="utf-8").replace(
            "http://xmuse-gbrain:3131", srv.url
        )
        (home_a / "config.yaml").write_text(cfg_text, encoding="utf-8")
        (home_b / "config.yaml").write_text(cfg_text, encoding="utf-8")

        pa = mod.XMuseGBrainMemoryProvider()
        pb = mod.XMuseGBrainMemoryProvider()
        pa.initialize("sess-1", hermes_home=str(home_a), agent_context="primary")
        pb.initialize("sess-1", hermes_home=str(home_b), agent_context="primary")
        pa.sync_turn("Alpha profile orchid secret note", "Saved alpha", session_id="sess-1")
        pb.sync_turn("Beta profile sapphire secret note", "Saved beta", session_id="sess-1")

        assert "orchid" in pa.prefetch("orchid", session_id="sess-1")
        assert pa.prefetch("sapphire", session_id="sess-1") == ""
        assert "sapphire" in pb.prefetch("sapphire", session_id="sess-1")
        assert pb.prefetch("orchid", session_id="sess-1") == ""
        pa.shutdown()
        pb.shutdown()


def test_token_file_fallback_resolution(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_plugin_module()
    tok_file = tmp_path / "writer.token"
    tok_file.write_text("gb_file_token_9876543210\n", encoding="utf-8")
    monkeypatch.delenv("XMUSE_GBRAIN_TOKEN", raising=False)
    monkeypatch.setenv("XMUSE_GBRAIN_TOKEN_FILE", str(tok_file))

    assert mod.resolve_gbrain_token() == "gb_file_token_9876543210"

    monkeypatch.setenv("XMUSE_GBRAIN_TOKEN", "gb_env_override_12345")
    assert mod.resolve_gbrain_token() == "gb_env_override_12345"
