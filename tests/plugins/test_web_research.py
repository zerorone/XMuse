"""Behavioral & contract tests for plugins/xmuse-web-research (multi-source web research)."""

from __future__ import annotations

import asyncio
import concurrent.futures
import contextvars
import importlib.util
import json
import subprocess
import sys
import threading
import time
import types
from pathlib import Path
from typing import Any

import pytest
from ruamel.yaml import YAML

REPO_ROOT = Path(__file__).resolve().parents[2]
PLUGIN_DIR = REPO_ROOT / "plugins" / "xmuse-web-research"
CONFIG_TMPL = REPO_ROOT / "config" / "hermes" / "config.yaml.tmpl"
DOCKERFILE = REPO_ROOT / "docker" / "hermes-core" / "Dockerfile"


def _load_plugin() -> Any:
    pkg = "xmuse_web_research"
    for key in [k for k in sys.modules if k == pkg or k.startswith(f"{pkg}.")]:
        sys.modules.pop(key, None)
    spec = importlib.util.spec_from_file_location(
        pkg, PLUGIN_DIR / "__init__.py", submodule_search_locations=[str(PLUGIN_DIR)]
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[pkg] = mod
    spec.loader.exec_module(mod)
    return mod


def _hit(url: str, title: str, desc: str = "snippet", pos: int = 1) -> dict[str, Any]:
    return {"url": url, "title": title, "description": desc, "position": pos}


class _FakeProvider:
    def __init__(
        self,
        name: str,
        *,
        display_name: str | None = None,
        available: bool = True,
        keyless: bool = False,
        can_search: bool = True,
        can_extract: bool = False,
        search_results: list[dict[str, Any]] | None = None,
        search_error: str | None = None,
        search_exc: Exception | None = None,
        search_barrier: threading.Barrier | None = None,
        served_by: str | None = None,
        extract_results: dict[str, dict[str, Any]] | None = None,
        extract_exc: Exception | None = None,
        async_extract: bool = False,
    ) -> None:
        self.name = name
        self.display_name = display_name or name.title()
        self._available, self._keyless = available, keyless
        self._can_search, self._can_extract = can_search, can_extract
        self._search_results = search_results or []
        self._search_error, self._search_exc = search_error, search_exc
        self._search_barrier = search_barrier
        self._served_by = served_by
        self._extract_results, self._extract_exc = extract_results or {}, extract_exc
        self._async_extract = async_extract
        self.search_calls: list[tuple[str, int]] = []
        self.extract_calls: list[list[str]] = []

    def is_available(self) -> bool:
        return self._available

    def is_keyless_available(self) -> bool:
        return self._keyless

    def supports_search(self) -> bool:
        return self._can_search

    def supports_extract(self) -> bool:
        return self._can_extract

    def search(self, query: str, limit: int = 5) -> dict[str, Any]:
        self.search_calls.append((query, limit))
        if self._search_barrier is not None:
            self._search_barrier.wait()
        if self._search_exc is not None:
            raise self._search_exc
        if self._search_error is not None:
            return {"success": False, "error": self._search_error}
        data = {"web": self._search_results[:limit]}
        if self._served_by:
            data["served_by"] = self._served_by
        return {"success": True, "data": data}

    def _do_extract(self, urls: list[str]) -> list[dict[str, Any]]:
        self.extract_calls.append(list(urls))
        if self._extract_exc is not None:
            raise self._extract_exc
        return [
            dict(self._extract_results[u])
            if u in self._extract_results
            else {"url": u, "title": "", "content": "", "error": "missing"}
            for u in urls
        ]

    def extract(self, urls: list[str], **kwargs: Any) -> Any:
        if not self._async_extract:
            return self._do_extract(urls)

        async def _coro() -> list[dict[str, Any]]:
            await asyncio.sleep(0)
            return self._do_extract(urls)

        return _coro()


def _public_only(url: str) -> bool:
    low = url.lower()
    blocked = ("127.0.0.1", "localhost", "169.254.169.254", "10.0.", "192.168.", "metadata.google.internal")
    return low.startswith(("http://", "https://")) and not any(b in low for b in blocked)


def test_manifest_and_registration_expose_only_web_research() -> None:
    manifest = YAML(typ="safe").load((PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8"))
    assert manifest["name"] == "xmuse-web-research"
    assert manifest["kind"] == "standalone"
    assert manifest["provides_tools"] == ["web_research"]
    assert "plugins.xmuse_web_research" in (manifest.get("config_keys") or [])

    mod = _load_plugin()
    assert mod.ALLOWED_TOOL_NAMES == frozenset({"web_research"})
    registered: dict[str, dict[str, Any]] = {}
    ctx = types.SimpleNamespace(register_tool=lambda **kw: registered.__setitem__(kw["name"], kw))
    mod.register(ctx)
    assert set(registered) == {"web_research"}
    assert registered["web_research"]["toolset"] == "xmuse-web-research"
    assert registered["web_research"].get("override", False) is False
    props = registered["web_research"]["schema"]["parameters"]["properties"]
    assert set(props) >= {"question", "mode", "context", "max_results", "max_extract_pages"}
    assert props["mode"]["enum"] == ["auto", "broad", "technical", "verify"]


def test_registered_handler_redacts_each_egress_before_truncation(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_plugin()
    opaque = "opaque-value-" + "Z" * 19
    monkeypatch.setenv("WR_DECISION_KEY", opaque)
    token = "tvly-" + "U" * 20
    proxy = "vless" + "://id@proxy.invalid:443/secret-route?security=tls"
    url = "https://docs.example.org/page"
    provider = _FakeProvider(
        "tavily", can_extract=True,
        search_results=[_hit(f"{url}?api_key={opaque}", f"Title {opaque}", f"Summary {proxy} {token}")],
        extract_results={url: {"url": url, "content": f"Evidence {opaque} {proxy} {token}"}},
    )
    inputs = {}

    def decide(stage, messages, timeout):
        inputs[stage] = json.loads(messages[-1]["content"])
        if stage == "plan":
            return json.dumps({
                "effective_mode": "broad", "extract_top_k": 1,
                "queries": [{"provider": "tavily", "query": f"rewrite {token} {proxy} {opaque}"}],
            })
        return json.dumps({"consensus_findings": [f"finding {opaque}"],
                           "conflicts_or_gaps": [], "recommended_points": []})

    router = mod.XMuseWebResearchRouter(
        provider_lister=lambda: [provider], decision_fn=decide, url_safety_fn=_public_only,
        config={"decision_model": {"api_key_env": "WR_DECISION_KEY"}},
    )
    tools = {}
    mod.register(types.SimpleNamespace(register_tool=lambda **kw: tools.update(kw)), router=router)
    raw = tools["handler"]({
        "question": "Q" * 385 + opaque, "context": f"Context {token} {opaque} {proxy}",
        "mode": "technical", "max_extract_pages": 1, "max_results": 2,
    }, tool_call_id="local-test")
    result = json.loads(raw)
    assert result["ok"] and result["mode"] == "technical"
    assert inputs["plan"]["question"].startswith("QQQ") and inputs["plan"]["context"].startswith("Context ")
    assert provider.search_calls == [(result["plan"]["queries"][0]["query"], 2)]
    assert provider.search_calls[0][0].startswith("rewrite ")
    assert provider.extract_calls == [[url]]
    evidence = inputs["synthesis"]["sources"][0]
    assert evidence["title"].startswith("Title ") and evidence["snippet"].startswith("Summary ")
    assert evidence["extracted_excerpt"].startswith("Evidence ")
    assert result["synthesis"]["consensus_findings"][0].startswith("finding ")
    for destination in (json.dumps(inputs), str(provider.search_calls), raw):
        for secret in (opaque[:13], token, "proxy.invalid", "secret-route"):
            assert secret not in destination
    invalid = tools["handler"]({"question": "q", "mode": opaque})
    assert json.loads(invalid)["error"] == "InvalidMode" and opaque not in invalid


def test_input_validation_and_all_providers_failed_surface_structured_errors() -> None:
    mod = _load_plugin()
    empty_router = mod.XMuseWebResearchRouter(
        provider_lister=list, config={"decision_model": {"enabled": False}}
    )
    assert empty_router.research("   ")["error"] == "InvalidQuestion"
    assert empty_router.research("What is RRF?", mode="fast")["error"] == "InvalidMode"
    assert empty_router.research("What is RRF?", mode="broad")["error"] == "NoSearchProviderAvailable"

    broken = _FakeProvider("tavily", search_exc=RuntimeError("network unreachable"))
    broken_router = mod.XMuseWebResearchRouter(
        provider_lister=lambda: [broken], url_safety_fn=_public_only, config={"decision_model": {"enabled": False}}
    )
    failed = broken_router.research("test outage", mode="broad", max_extract_pages=0)
    assert failed["ok"] is False and failed["error"] == "AllSearchProvidersFailed"
    assert failed["provider_status"]["tavily"]["status"] == "failed"


def test_scoped_secrets_and_adjacent_chinese_text_are_redacted_before_search(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_plugin()
    opaque = "scoped-opaque-" + "R" * 12
    agent_key = "tvly-" + "T" * 19
    proxy = "vless" + "://fake@proxy.invalid:443/route"
    monkeypatch.setitem(sys.modules, "agent.web_search_provider", types.SimpleNamespace(
        get_provider_env=lambda key: opaque if key == "WR_PROFILE_KEY" else "",
    ))
    monkeypatch.setitem(sys.modules, "xmuse_vault_cards", types.SimpleNamespace(
        redact_vault_secrets=lambda text: text.replace("vault-value", "[REDACTED]"),
    ))
    provider = _FakeProvider("exa")
    router = mod.XMuseWebResearchRouter(
        provider_lister=lambda: [provider],
        config={"decision_model": {"enabled": False, "api_key_env": "WR_PROFILE_KEY"}},
    )
    question = f"检索{agent_key}和代理{proxy} 另有{opaque} vault-value API-Key: local-example"
    result = router.research(question, max_extract_pages=0)
    assert result["ok"] and provider.search_calls == [(result["question"], 5)]
    assert result["question"].startswith("检索")
    for token in (opaque, agent_key, "proxy.invalid", "vault-value", "local-example"):
        assert token not in str(provider.search_calls) and token not in json.dumps(result)


def test_rules_redact_before_search_and_failover_and_keep_context(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_plugin()
    value = "opaque-" + "D" * 15
    monkeypatch.setenv("WR_TEST_KEY", value)
    profile = contextvars.ContextVar("profile", default="unbound")
    profile.set("research-test")
    calls = []

    def fail(query, limit):
        calls.append((profile.get(), query, limit))
        raise ValueError("failure " + value)

    primary = _FakeProvider("exa")
    primary.search = fail
    backup = _FakeProvider("parallel", search_results=[_hit("https://example.org/doc", "ok")])
    router = mod.XMuseWebResearchRouter(
        provider_lister=lambda: [primary, backup],
        config={"decision_model": {"enabled": False, "api_key_env": "WR_TEST_KEY"}},
    )
    result = router.research(f"check {value} token=small-value", mode="technical", max_results=0, max_extract_pages=-1)
    assert result["ok"] and result["question"].startswith("check ")
    assert calls == [("research-test", result["question"], 1)]
    assert backup.search_calls == [(result["question"], 1)]
    assert result["plan"]["extract_top_k"] == 0
    assert value not in json.dumps(result) and "small-value" not in json.dumps(result)


def test_dynamic_registry_and_config_overrides_via_registered_handler(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    mod = _load_plugin()
    order = []
    xai = _FakeProvider("xai")
    oai = _FakeProvider("openai-native")
    keyless = _FakeProvider("parallel", available=False, keyless=True)
    custom = _FakeProvider("custom-scholar", search_results=[_hit("https://papers.example.org/rrf", "RRF")])
    exa = _FakeProvider("exa", search_results=[_hit("https://docs.example.org/rrf", "Exa")])
    config = tmp_path / "config.yaml"

    def list_providers():
        order.append("list")
        return [xai, oai, keyless, custom, exa]

    monkeypatch.setitem(sys.modules, "tools.web_tools", types.SimpleNamespace(
        _ensure_web_plugins_loaded=lambda: order.append("ensure"),
    ))
    monkeypatch.setitem(sys.modules, "agent.web_search_registry", types.SimpleNamespace(list_providers=list_providers))
    monkeypatch.setitem(sys.modules, "hermes_cli.config", types.SimpleNamespace(
        load_config_readonly=lambda: YAML(typ="safe").load(config),
    ))
    registered = {}
    mod.register(types.SimpleNamespace(register_tool=lambda **kw: registered.update(kw)))
    args = {"question": "RRF paper", "mode": "technical", "max_results": 4, "max_extract_pages": 0}
    defaults = "plugins:\n  xmuse_web_research:\n    decision_model: {enabled: false}\n"
    config.write_text(defaults, encoding="utf-8")
    baseline = json.loads(registered["handler"](args))
    config.write_text(defaults + "    semantic_primary: [custom-scholar]\n", encoding="utf-8")
    override = json.loads(registered["handler"](args))
    assert order == ["ensure", "list"] * 2
    assert baseline["ok"] and override["ok"]
    assert baseline["available_providers"]["search"] == override["available_providers"]["search"] == ["custom-scholar", "exa"]
    assert baseline["sources"][0]["matched_providers"] == ["exa"]
    assert override["sources"][0]["matched_providers"] == ["custom-scholar"]
    assert exa.search_calls == custom.search_calls == [("RRF paper", 4)]
    assert not xai.search_calls and not oai.search_calls and not keyless.search_calls

    # Keyless fallback activates ONLY when zero keyed providers exist.
    keyless_ok = _FakeProvider("parallel", available=False, keyless=True, search_results=[_hit("https://example.org/free", "Free")])
    router_k = mod.XMuseWebResearchRouter(
        provider_lister=lambda: [xai, keyless_ok], url_safety_fn=_public_only, config={"decision_model": {"enabled": False}}
    )
    res_k = router_k.research("latest postgres release", mode="broad", max_extract_pages=0)
    assert res_k["ok"] is True and res_k["available_providers"]["search"] == ["parallel"]
    assert res_k["provider_status"]["parallel"]["tier"] == "keyless"


def test_keyless_served_by_counts_actual_responder_once_and_keeps_aliases() -> None:
    mod = _load_plugin()
    url = "https://news.example.org/item"
    aliases = [url + "?utm_medium=ring", url + "#intro", url + "/"]
    exa = _FakeProvider(
        "exa", available=False, keyless=True, served_by="  Parallel  ",
        search_results=[_hit(aliases[0], "A"), _hit(aliases[1], "B"), _hit(aliases[0], "C")],
    )
    parallel = _FakeProvider("parallel", available=False, keyless=True, search_results=[_hit(aliases[2], "D")])
    router = mod.XMuseWebResearchRouter(
        provider_lister=lambda: [exa, parallel], config={"decision_model": {"enabled": False}},
    )
    result = router.research("news", mode="broad", max_extract_pages=0)
    assert exa.search_calls and parallel.search_calls
    assert result["provider_status"]["exa"]["served_by"] == "parallel"
    assert "served_by" not in result["provider_status"]["parallel"]
    source, = result["sources"]
    assert source["url"] == url and sorted(source["raw_urls"]) == sorted(aliases)
    assert source["matched_providers"] == ["parallel"]
    assert source["provider_snippets"] == {"parallel": "snippet"}
    assert source["rrf_score"] == round(1 / 61, 6)
    assert source["consensus"] is False and result["consensus_count"] == 0


@pytest.mark.parametrize("shape", ["data", "results", "data.results"])
def test_alternative_registry_result_envelopes_preserve_evidence(shape: str) -> None:
    mod = _load_plugin()
    provider = _FakeProvider("custom")
    url = "https://example.org/article"
    results = [None, {"href": url, "snippet": "independent evidence"}]
    payloads = {"data": results, "results": results, "data.results": {"results": results}}
    provider.search = lambda *_: {"success": True, shape.split(".")[0]: payloads[shape]}
    result = mod.XMuseWebResearchRouter(
        provider_lister=lambda: [provider], config={"decision_model": {"enabled": False}},
    ).research("q", max_extract_pages=0)
    source, = result["sources"]
    assert source["url"] == url and source["provider_snippets"] == {"custom": "independent evidence"}


def test_duplicate_url_in_one_response_keeps_first_hit_and_one_rrf_contribution() -> None:
    mod = _load_plugin()
    url = "https://example.org/article"
    alias = url + "?utm_source=repeat#intro"
    next_url = "https://example.org/next"
    provider = _FakeProvider("tavily", search_results=[
        _hit(url, "First", "original"),
        _hit(alias, "Duplicate", "much longer duplicate snippet", 2),
        _hit(next_url, "Second", "next", 3),
    ])
    result = mod.XMuseWebResearchRouter(
        provider_lister=lambda: [provider], config={"decision_model": {"enabled": False}},
    ).research("q", max_extract_pages=0)
    first, second = result["sources"]
    assert first["raw_urls"] == [url, alias] and first["title"] == "First"
    assert first["snippet"] == "original" and first["provider_snippets"] == {"tavily": "original"}
    assert first["rrf_score"] == round(1 / 61, 6) and first["matched_providers"] == ["tavily"]
    assert second["url"] == next_url and second["rrf_score"] == round(1 / 62, 6)
    assert result["consensus_count"] == 0


@pytest.mark.parametrize("route", ["#/", "#!/"])
def test_spa_routes_preserve_distinct_evidence_and_redacted_originals(route: str) -> None:
    mod = _load_plugin()
    base = "https://docs.example.org/app"
    first = base + "?utm_source=one" + route + "page-a//"
    second = base + route + "page-a"
    other = base + route + "page-b"
    tavily = _FakeProvider("tavily", search_results=[
        _hit(first, "A", "price 10"), _hit(second, "duplicate", "other text"), _hit(other, "B"),
    ])
    exa = _FakeProvider("exa", search_results=[
        _hit(base + "?access_token=private-test-value" + route + "page-a", "A", "price 20"),
    ])
    result = mod.XMuseWebResearchRouter(
        provider_lister=lambda: [tavily, exa], config={"decision_model": {"enabled": False}},
    ).research("price", mode="broad", max_extract_pages=0)
    best, rest = result["sources"]
    assert best["url"] == second and rest["url"] == other
    assert sorted(best["raw_urls"]) == sorted([first, second])
    assert best["provider_snippets"] == {"tavily": "price 10", "exa": "price 20"}
    assert best["rrf_score"] == round(2 / 61, 6) and result["consensus_count"] == 1
    assert "private-test-value" not in json.dumps(result)
    assert mod.normalize_url(base + "#intro") == base
    assert mod.normalize_url(base + route + "page//a/?next=https://a.example") == base + route + "page/a?next=https://a.example"


def test_decision_model_plan_concurrency_clamping_rrf_and_synthesis() -> None:
    mod = _load_plugin()
    barrier = threading.Barrier(2, timeout=2.0)
    tavily = _FakeProvider(
        "tavily", can_extract=True, search_barrier=barrier,
        search_results=[
            _hit("HTTPS://Docs.Example.com/pgvector/?utm_source=tavily&ref_src=x&b=2&a=1#intro", "pgvector 1.0", "Notes", 1),
            _hit("https://blog.example.com/cn", "中文指南", "实践总结", 2),
        ],
    )
    exa = _FakeProvider(
        "exa", can_extract=True, search_barrier=barrier,
        search_results=[
            _hit("https://docs.example.com/pgvector?a=1&b=2&fbclid=zzz", "pgvector Release", "HNSW improvements", 1),
            _hit("https://docs.example.com/pgvector/?utm_medium=dup&b=2&a=1", "Dup", "No double count", 2),
        ],
    )
    firecrawl = _FakeProvider(
        "firecrawl", can_extract=True, async_extract=True,
        extract_results={
            "https://docs.example.com/pgvector?a=1&b=2": {
                "url": "https://docs.example.com/pgvector?a=1&b=2",
                "title": "pgvector Docs",
                "content": "Markdown " + ("A" * 4000),
            }
        },
    )
    extra = _FakeProvider("extra")
    seen: dict[str, str] = {}

    def fake_decision(stage: str, messages: list[dict[str, str]], timeout_s: float) -> str:
        seen[stage] = messages[-1]["content"]
        if stage == "plan":
            return json.dumps({
                "effective_mode": "broad",
                "queries": [
                    {"provider": "nonexistent", "query": "drop"},
                    {"provider": "tavily", "query": "pgvector 1.0 新特性"},
                    {"provider": "exa", "query": "pgvector 1.0 HNSW release"},
                    {"provider": "tavily", "query": "dup provider"},
                    {"provider": "firecrawl", "query": "third source"},
                    {"provider": "extra", "query": "drop over cap"},
                ],
                "extract_top_k": 9,
            })
        return json.dumps({
            "consensus_findings": ["HNSW indexing improved"],
            "conflicts_or_gaps": ["Hardware benchmark variance"],
            "recommended_points": ["Verify memory limits"],
        })

    router = mod.XMuseWebResearchRouter(
        provider_lister=lambda: [tavily, exa, firecrawl, extra], decision_fn=fake_decision,
        url_safety_fn=_public_only, config={"decision_model": {"enabled": True, "timeout_s": 5.0}},
    )
    res = router.research("pgvector 1.0 变化", mode="auto", context="C" * 1500, max_results=99, max_extract_pages=9)
    assert res["ok"] is True and res["mode"] == "broad" and res["decision_model_used"] is True
    assert res["decision_fallback_reason"] is None and json.loads(seen["plan"])["context"] == "C" * 800
    assert {p["name"] for p in json.loads(seen["plan"])["available_search_providers"]} == {"tavily", "exa", "firecrawl", "extra"}
    assert firecrawl.search_calls == [("third source", 10)] and not extra.search_calls
    assert tavily.search_calls == [("pgvector 1.0 新特性", 10)] and exa.search_calls == [("pgvector 1.0 HNSW release", 10)]
    assert len(res["plan"]["queries"]) == 3 and res["plan"]["extract_top_k"] == 3

    top = res["sources"][0]
    assert top["url"] == "https://docs.example.com/pgvector?a=1&b=2"
    assert top["matched_providers"] == ["exa", "tavily"] and top["consensus"] is True and res["consensus_count"] == 1
    assert top["rrf_score"] == round((1.0 / 61.0) * 2, 6) and len(res["sources"]) == 2
    assert len(top["raw_urls"]) == 3
    assert top["extracted_excerpt"].startswith("Markdown ") and len(top["extracted_excerpt"]) <= 3000
    assert res["synthesis"]["consensus_findings"] == ["HNSW indexing improved"]


def test_decision_model_fail_open_on_timeout_invalid_json_and_synthesis_error() -> None:
    mod = _load_plugin()
    p1 = _FakeProvider("tavily", search_results=[_hit("https://example.com/pricing", "Pricing", "$20")])
    p2 = _FakeProvider("exa", search_results=[_hit("https://example.com/pricing", "Pricing", "$20/mo")])
    p3 = _FakeProvider("keenable", search_results=[_hit("https://example.com/pricing", "Pricing", "Confirmed")])

    router_t = mod.XMuseWebResearchRouter(
        provider_lister=lambda: [p1, p2, p3], decision_fn=lambda *_: (time.sleep(0.5) or "{}"),
        url_safety_fn=_public_only, config={"decision_model": {"enabled": True, "timeout_s": 0.08}},
    )
    t0 = time.monotonic()
    res_t = router_t.research("对比最新价格与政策", mode="auto", max_extract_pages=0)
    assert time.monotonic() - t0 < 0.45 and res_t["ok"] is True and res_t["mode"] == "verify"
    assert res_t["decision_model_used"] is False and "timeout" in (res_t["decision_fallback_reason"] or "")
    assert res_t["synthesis"] is None and set(res_t["provider_status"]) == {"tavily", "exa", "keenable"}

    router_b = mod.XMuseWebResearchRouter(
        provider_lister=lambda: [p1, p2, p3], decision_fn=lambda *_: "not json!",
        url_safety_fn=_public_only, config={"decision_model": {"enabled": True, "timeout_s": 2.0}},
    )
    res_b = router_b.research("Python asyncio RuntimeError traceback", mode="auto", max_extract_pages=0)
    assert res_b["ok"] is True and res_b["mode"] == "technical" and res_b["decision_model_used"] is False

    def _plan_ok_synth_err(stage: str, *_: Any) -> str:
        if stage == "plan":
            return json.dumps({"effective_mode": "broad", "queries": [{"provider": "tavily", "query": "q"}], "extract_top_k": 0})
        raise RuntimeError("upstream 502")

    router_h = mod.XMuseWebResearchRouter(
        provider_lister=lambda: [p1, p2], decision_fn=_plan_ok_synth_err,
        url_safety_fn=_public_only, config={"decision_model": {"enabled": True, "timeout_s": 2.0}},
    )
    res_h = router_h.research("overview", mode="auto", max_extract_pages=0)
    assert res_h["ok"] is True and res_h["decision_model_used"] is True and res_h["synthesis"] is None
    assert "synthesis" in (res_h["decision_fallback_reason"] or "") and len(res_h["sources"]) == 1


def test_keyed_search_failover() -> None:
    mod = _load_plugin()
    tavily = _FakeProvider("tavily", search_results=[_hit("https://a.example.com/1", "A1")])
    exa_fail = _FakeProvider("exa", search_error="HTTP 429 rate limited")
    parallel_bk = _FakeProvider("parallel", search_results=[_hit("https://a.example.com/1", "A1 Backup")])
    keenable_keyless = _FakeProvider("keenable", available=False, keyless=True, search_results=[_hit("https://no.example.com", "No")])

    router = mod.XMuseWebResearchRouter(
        provider_lister=lambda: [tavily, exa_fail, parallel_bk, keenable_keyless],
        url_safety_fn=_public_only, config={"decision_model": {"enabled": False}},
    )
    res = router.research("general topic", mode="broad", max_extract_pages=0)
    assert res["ok"] is True and res["provider_status"]["exa"]["status"] == "failed"
    assert res["provider_status"]["parallel"]["role"] == "failover"
    assert res["provider_status"]["parallel"]["failover_for"] == "exa"
    assert "keenable" not in res["provider_status"] and res["consensus_count"] == 1


def test_invalid_model_queries_fall_back_to_rules_and_malformed_provider_changes_source() -> None:
    mod = _load_plugin()
    malformed = _FakeProvider("exa")
    malformed.search = lambda *_: None
    backup = _FakeProvider("parallel", search_results=[_hit("https://example.org/guide", "guide")])
    entries = [None, {"provider": "exa", "query": {"text": "ignore"}}, {"provider": "parallel", "query": "  "}]
    result = mod.XMuseWebResearchRouter(
        provider_lister=lambda: [malformed, backup],
        decision_fn=lambda *_: json.dumps({"effective_mode": "technical", "queries": entries}),
    ).research("API docs", max_extract_pages=0)
    assert result["plan"]["source"] == "rules" and "plan_no_valid_providers" in result["decision_fallback_reason"]
    assert result["provider_status"]["exa"]["status"] == "failed"
    assert result["provider_status"]["parallel"]["failover_for"] == "exa"
    assert result["ok"] and backup.search_calls == [("API docs", 5)]


@pytest.mark.parametrize("planned", [["tavily"], ["tavily", "exa"]])
def test_verify_completes_plan_before_search_despite_consensus(planned: list[str]) -> None:
    mod = _load_plugin()
    providers = [
        _FakeProvider(name, search_results=[_hit("https://docs.example.org/shared", name, name)])
        for name in ["tavily", "exa", "keenable", "brave-free", "extra"]
    ]

    def decide(stage, *_):
        if stage == "plan":
            return json.dumps({"effective_mode": "verify", "extract_top_k": 0,
                               "queries": [{"provider": name, "query": name} for name in planned]})
        return json.dumps({"consensus_findings": [], "conflicts_or_gaps": [], "recommended_points": []})

    result = mod.XMuseWebResearchRouter(provider_lister=lambda: providers, decision_fn=decide).research("核实")
    expected = ["tavily", "exa", "keenable"]
    assert result["plan"]["source"] == "decision_model" and result["mode"] == "verify"
    assert [q["provider"] for q in result["plan"]["queries"]] == expected
    assert [p.name for p in providers if p.search_calls] == expected
    assert providers[0].search_calls == [("tavily", 5)] and providers[2].search_calls == [("核实", 5)]
    assert result["sources"][0]["matched_providers"] == sorted(expected)


def test_failed_calls_also_count_towards_three_provider_budget() -> None:
    mod = _load_plugin()
    providers = [_FakeProvider(name, search_error="busy") for name in ("tavily", "exa", "keenable", "parallel")]
    result = mod.XMuseWebResearchRouter(
        provider_lister=lambda: providers, config={"decision_model": {"enabled": False}},
    ).research("fact-check", mode="verify")
    assert result["error"] == "AllSearchProvidersFailed"
    assert [len(p.search_calls) for p in providers] == [1, 1, 1, 0]
    assert set(result["provider_status"]) == {"tavily", "exa", "keenable"}


def test_verify_uses_distinct_providers_for_overlapping_roles() -> None:
    mod = _load_plugin()
    providers = [_FakeProvider(name) for name in ("parallel", "tavily", "keenable", "custom")]
    plan = {"effective_mode": "verify", "queries": [{"provider": "parallel", "query": "primary"}]}
    result = mod.XMuseWebResearchRouter(
        provider_lister=lambda: providers, decision_fn=lambda *_: json.dumps(plan),
    ).research("q", max_extract_pages=0)
    assert [query["provider"] for query in result["plan"]["queries"]] == ["parallel", "tavily", "keenable"]
    assert [len(provider.search_calls) for provider in providers] == [1, 1, 1, 0]


def test_slow_provider_cannot_delay_failover_or_exceed_deadline() -> None:
    mod = _load_plugin()
    release = threading.Event()
    backup_started = []
    slow = _FakeProvider("tavily")
    flaky = _FakeProvider("exa", search_exc=RuntimeError("outage"))
    backup = _FakeProvider("parallel")

    def stall(query, limit):
        release.wait(2)
        return {"success": True, "data": {"web": [_hit("https://example.org/late", "late")]}}

    def recover(query, limit):
        backup_started.append(time.monotonic())
        return {"success": True, "data": {"web": [_hit("https://example.org/recovered", "ok")]}}

    slow.search = stall
    backup.search = recover
    router = mod.XMuseWebResearchRouter(
        provider_lister=lambda: [slow, flaky, backup],
        config={"search_timeout_s": 0.4, "decision_model": {"enabled": False}},
    )
    start = time.monotonic()
    try:
        result = router.research("topic", mode="broad", max_extract_pages=0)
        assert backup_started and backup_started[0] - start < 0.4
        assert time.monotonic() - start < 1
    finally:
        release.set()
    status = result["provider_status"]
    assert status["tavily"]["status"] == "failed" and "timed out" in status["tavily"]["error"]
    assert status["parallel"]["failover_for"] == "exa" and status["parallel"]["status"] == "ok"
    assert result["ok"] and [s["title"] for s in result["sources"]] == ["ok"]


@pytest.mark.parametrize("value", ["Infinity", "-Infinity", "NaN", "1e309"])
def test_nonfinite_model_budgets_fall_back_without_losing_search(value: str) -> None:
    mod = _load_plugin()
    provider = _FakeProvider("tavily", search_results=[_hit("https://example.org/page", "Page")])

    def decide(stage, *_):
        if stage == "plan":
            return ('{"effective_mode":"broad","queries":[{"provider":"tavily","query":"custom"}],'
                    '"extract_top_k":' + value + '}')
        return "{}"

    result = mod.XMuseWebResearchRouter(
        provider_lister=lambda: [provider], decision_fn=decide, url_safety_fn=_public_only,
    ).research("q", max_results=float(value), max_extract_pages=1)
    assert result["ok"] and result["sources"][0]["title"] == "Page"
    assert result["plan"]["source"] == "rules" and result["plan"]["extract_top_k"] == 1
    assert provider.search_calls == [("q", 5)]
    assert result["decision_model_used"] is False
    assert "plan_invalid_json" in (result["decision_fallback_reason"] or "")
    json.dumps(result, allow_nan=False)


def test_fused_results_truncated_after_ranking() -> None:
    mod = _load_plugin()
    shared = "https://example.org/shared"
    providers = [
        _FakeProvider(name, search_results=[_hit("https://example.org/" + name, name), _hit(shared, "Shared")])
        for name in ("tavily", "exa", "keenable")
    ]
    result = mod.XMuseWebResearchRouter(
        provider_lister=lambda: providers, config={"decision_model": {"enabled": False}},
    ).research("compare", mode="verify", max_results=2, max_extract_pages=0)
    assert len(result["sources"]) == 2 and result["sources"][0]["url"] == shared
    assert result["sources"][0]["rrf_score"] == round(3 / 62, 6)
    assert result["consensus_count"] == 1


@pytest.mark.parametrize("host", ["127.0.0.1", "169.254.169.254", "localhost"])
def test_default_url_safety_blocks_local_addresses_before_extract(host: str) -> None:
    mod = _load_plugin()
    url = f"http://{host}/sensitive"
    assert mod.default_url_safety_check(url) is False
    provider = _FakeProvider("tavily", can_extract=True, search_results=[_hit(url, "local")])
    result = mod.XMuseWebResearchRouter(
        provider_lister=lambda: [provider], config={"decision_model": {"enabled": False}},
    ).research("q")
    assert result["sources"][0]["extract_status"] == "ssrf_blocked"
    assert not provider.extract_calls


def test_default_safety_uses_native_checks_or_all_dns_answers(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_plugin()
    url = "https://docs.example.org/article"
    monkeypatch.setitem(sys.modules, "utils.url_safety", types.SimpleNamespace(is_safe_url=lambda u: u != url))
    assert mod.default_url_safety_check(url) is False
    monkeypatch.setitem(sys.modules, "utils.url_safety", None)
    hosts = ["8.8.8.8"]
    monkeypatch.setattr("socket.getaddrinfo", lambda *a, **kw: [(0, 0, 0, "", (h, 443)) for h in hosts])
    assert mod.default_url_safety_check(url) is True
    hosts.append("::ffff:127.0.0.1")
    assert mod.default_url_safety_check(url) is False
    assert mod.default_url_safety_check("file:///tmp/test") is False
    assert mod.default_url_safety_check("https://100.64.0.1") is False
    assert mod.default_url_safety_check("http://[::1]") is False
    assert mod.default_url_safety_check("https://example.org:invalid") is False


def test_invalid_provider_links_are_omitted_and_urls_preserve_nondefault_ports() -> None:
    mod = _load_plugin()
    urls = ["", "ftp://example.org/", "http://example.org:invalid", "https://[::1]:443/a#intro", "http://example.org:81/a"]
    provider = _FakeProvider("exa", search_results=[_hit(url, "entry") for url in urls])
    result = mod.XMuseWebResearchRouter(
        provider_lister=lambda: [provider], config={"decision_model": {"enabled": False}},
    ).research("q", max_extract_pages=0)
    assert [s["url"] for s in result["sources"]] == ["https://[::1]/a", "http://example.org:81/a"]


def test_native_policy_gates_before_extraction_and_after_redirect(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_plugin()
    blocked = "https://blocked.example.org/a"
    jump = "https://example.org/jump"
    allowed = "https://example.org/allowed"
    checked = []

    def policy(url):
        checked.append(url)
        return {"rule": "blocked.example.org"} if url == blocked else None

    monkeypatch.setitem(sys.modules, "tools.website_policy", types.SimpleNamespace(check_website_access=policy))
    backup = _FakeProvider(
        "exa", can_extract=True, search_results=[_hit(u, u) for u in (blocked, jump, allowed)],
        extract_results={allowed: {"url": allowed, "content": "ok"}},
    )
    fire = _FakeProvider("firecrawl", can_search=False, can_extract=True, extract_results={
        jump: {"url": blocked, "metadata": {"sourceURL": jump}, "content": "forbidden"},
        allowed: {"url": allowed, "error": "503"},
    })
    result = mod.XMuseWebResearchRouter(
        provider_lister=lambda: [fire, backup], url_safety_fn=_public_only, config={"decision_model": {"enabled": False}},
    ).research("q", max_extract_pages=3)
    assert checked.count(blocked) == 2 and jump in checked and allowed in checked
    assert [url for batch in fire.extract_calls for url in batch] == [jump, allowed]
    assert backup.extract_calls == [[allowed]]
    assert [s["extract_status"] for s in result["sources"]] == ["policy_blocked", "policy_blocked", "ok"]
    assert "forbidden" not in json.dumps(result)


@pytest.mark.parametrize("reason", ["redirect", "metadata", "firecrawl", "envelope", "status", "exception", "ssrf"])
def test_extract_denial_never_retries_with_another_provider(reason: str) -> None:
    mod = _load_plugin()
    url = "https://docs.example.org/start"
    final = "https://denied.example.org/target"
    backup = _FakeProvider(
        "exa", can_extract=True, search_results=[_hit(url, "Doc")],
        extract_results={url: {"url": url, "content": "forbidden"}},
    )
    fire = _FakeProvider("firecrawl", can_search=False, can_extract=True)

    def extract(urls, **kwargs):
        fire.extract_calls.append(urls)
        if reason == "exception":
            raise RuntimeError("Blocked by website policy: restricted")
        if reason == "envelope":
            return {"success": False, "error": "Blocked by website policy"}
        if reason == "status":
            return {"status": "policy_blocked", "error": "Denied"}
        if reason == "firecrawl":
            return [{"url": final, "error": "Denied", "blocked_by_policy": {"rule": "denied.example.org"}}]
        if reason == "ssrf":
            return [{"url": "http://127.0.0.1/private", "error": "Blocked: URL targets a private or internal network address"}]
        if reason == "metadata":
            return [{"url": url, "metadata": {"source_url": url, "url": final}, "content": "forbidden"}]
        return [{"url": final, "content": "forbidden"}]

    fire.extract = extract
    router = mod.XMuseWebResearchRouter(
        provider_lister=lambda: [fire, backup], url_safety_fn=_public_only,
        website_policy_fn=lambda u: {"rule": "denied"} if u == final and reason != "firecrawl" else None,
        config={"decision_model": {"enabled": False}},
    )
    result = router.research("q")
    source, = result["sources"]
    assert fire.extract_calls == [[url]] and not backup.extract_calls
    assert source["extract_status"] == ("ssrf_blocked" if reason == "ssrf" else "policy_blocked")
    assert source["extracted_excerpt"] == "" and "forbidden" not in json.dumps(result)


def test_ssrf_gate_and_async_extract_failover_inside_running_event_loop() -> None:
    mod = _load_plugin()
    tavily = _FakeProvider(
        "tavily", can_extract=True,
        search_results=[
            _hit("http://127.0.0.1:8080/internal", "Local", "ssrf", 1),
            _hit("http://169.254.169.254/latest/meta-data", "Meta", "ssrf", 2),
            _hit("https://public.example.org/article", "Public", "safe", 3),
            _hit("https://redirect.example.org/jump", "Redirect", "jump", 4),
        ],
        extract_results={
            "https://public.example.org/article": {"url": "https://public.example.org/article", "title": "Public", "content": "Clean markdown"},
            "https://redirect.example.org/jump": {
                "url": "http://127.0.0.1/secret", "title": "Bad", "content": "SECRET",
                "metadata": {"sourceURL": "https://redirect.example.org/jump"},
            },
        },
    )
    firecrawl = _FakeProvider("firecrawl", can_search=False, can_extract=True, async_extract=True, extract_exc=RuntimeError("503"))
    router = mod.XMuseWebResearchRouter(
        provider_lister=lambda: [tavily, firecrawl], url_safety_fn=_public_only, config={"decision_model": {"enabled": False}}
    )

    async def _run() -> dict[str, Any]:
        return router.research("public article", mode="broad", max_results=5, max_extract_pages=2)

    res = asyncio.run(_run())
    for urls in firecrawl.extract_calls + tavily.extract_calls:
        assert "http://127.0.0.1:8080/internal" not in urls and "http://169.254.169.254/latest/meta-data" not in urls
    by_url = {s["url"]: s for s in res["sources"]}
    assert by_url["http://127.0.0.1:8080/internal"]["extract_status"] == "ssrf_blocked"
    assert by_url["http://169.254.169.254/latest/meta-data"]["extract_status"] == "ssrf_blocked"
    assert by_url["https://public.example.org/article"]["extracted_excerpt"] == "Clean markdown"
    assert by_url["https://redirect.example.org/jump"]["extract_status"] == "ssrf_blocked"
    assert by_url["https://redirect.example.org/jump"]["extracted_excerpt"] == ""
    assert res["provider_status"]["firecrawl"]["extract_status"] == "failed"
    assert res["provider_status"]["tavily"]["extract_status"] == "ok"


def test_redaction_strips_secrets_proxy_uris_and_opaque_decision_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_plugin()
    fake_sk = "-".join(["sk", "proj", "A" * 24])
    fake_fc = "-".join(["fc", "B" * 24])
    fake_proxy = "vless" + "://uuid@proxy.invalid:443?security=tls"
    opaque_key = "opaque-custom-secret-99887766"

    tavily = _FakeProvider(
        "tavily",
        search_results=[_hit(f"https://example.org/doc?api_key={fake_sk}&q=ok", f"T {fake_fc}", f"Bearer {fake_sk} {fake_proxy}")],
    )
    exa = _FakeProvider("exa", search_error=f"Auth failed {fake_sk} via {fake_proxy}")

    fake_agent, fake_aux = types.ModuleType("agent"), types.ModuleType("agent.auxiliary_client")

    def _raising_llm(**kw: Any) -> Any:
        raise RuntimeError(f"gateway rejected key={kw.get('api_key')}")

    fake_aux.call_llm = _raising_llm  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "agent", fake_agent)
    monkeypatch.setitem(sys.modules, "agent.auxiliary_client", fake_aux)
    monkeypatch.setenv("OPAQUE_DM_KEY", opaque_key)

    router = mod.XMuseWebResearchRouter(
        provider_lister=lambda: [tavily, exa], url_safety_fn=_public_only,
        config={"decision_model": {"enabled": True, "api_key_env": "OPAQUE_DM_KEY"}},
    )
    registered = {}
    mod.register(types.SimpleNamespace(register_tool=lambda **kw: registered.update(kw)), router=router)
    raw = registered["handler"]({"question": "check docs", "mode": "broad", "max_extract_pages": 0})
    result = json.loads(raw)
    assert result["plan"]["source"] == "rules" and "gateway rejected" in result["decision_fallback_reason"]
    assert result["provider_status"]["exa"]["status"] == "failed"
    assert result["sources"][0]["raw_urls"] == ["https://example.org/doc?q=ok"]
    for leak in (fake_sk, fake_fc, fake_proxy, opaque_key):
        assert leak not in raw
    assert json.loads(raw)["ok"] is True


def test_legacy_sync_decision_fallback_forwards_config(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_plugin()
    captured: list[dict[str, Any]] = []
    fake_agent, fake_aux = types.ModuleType("agent"), types.ModuleType("agent.auxiliary_client")

    def _fake_call_llm(**kwargs: Any) -> Any:
        captured.append(kwargs)
        body = (
            json.dumps({"effective_mode": "technical", "queries": [{"provider": "exa", "query": "call_llm"}], "extract_top_k": 0})
            if len(captured) == 1
            else json.dumps({"consensus_findings": ["verified"], "conflicts_or_gaps": [], "recommended_points": []})
        )
        content = [{"text": body[:5]}, types.SimpleNamespace(text=body[5:])]
        return types.SimpleNamespace(choices=[types.SimpleNamespace(message=types.SimpleNamespace(content=content))])

    fake_aux.call_llm = _fake_call_llm  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "agent", fake_agent)
    monkeypatch.setitem(sys.modules, "agent.auxiliary_client", fake_aux)
    monkeypatch.setenv("CUSTOM_DECISION_KEY", "unit-test-aux-key-0001")

    exa = _FakeProvider("exa", search_results=[_hit("https://example.org/aux", "Aux")])
    router = mod.XMuseWebResearchRouter(
        provider_lister=lambda: [exa], url_safety_fn=_public_only,
        config={
            "decision_model": {
                "enabled": True, "provider": "openai", "model": "gpt-4o-mini",
                "base_url": "https://relay.example.invalid/v1", "api_key_env": "CUSTOM_DECISION_KEY", "timeout_s": 7.5,
            }
        },
    )
    res = router.research("How does call_llm work?", mode="auto", max_extract_pages=0)
    assert res["ok"] is True and res["decision_model_used"] is True and len(captured) == 2
    assert captured[0]["task"] == "web_research" and captured[0]["provider"] == "openai"
    assert captured[0]["model"] == "gpt-4o-mini" and captured[0]["base_url"] == "https://relay.example.invalid/v1"
    assert captured[0]["api_key"] == "unit-test-aux-key-0001" and captured[0]["timeout"] == 7.5
    assert res["synthesis"]["consensus_findings"] == ["verified"]


def test_native_decision_search_and_async_extract_keep_hermes_context(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_plugin()
    session = contextvars.ContextVar("research_session", default=None)
    session.set("test-session")
    calls = []
    deadlines = []
    bridges = []
    pools = []

    async def llm(**kwargs):
        calls.append((session.get(), kwargs))
        if len(calls) == 1:
            return json.dumps({"effective_mode": "technical", "extract_top_k": 1,
                               "queries": [{"provider": "exa", "query": "native"}]})
        return json.dumps({"consensus_findings": ["confirmed"], "recommended_points": [], "conflicts_or_gaps": []})

    async def bounded(coro, timeout, *, label):
        deadlines.append((timeout, label))
        return types.SimpleNamespace(value=await coro, timed_out=False)

    def run_async(coro):
        bridges.append(session.get())
        return asyncio.run(coro)

    class NativePool(concurrent.futures.ThreadPoolExecutor):
        def __init__(self, max_workers, **kwargs):
            pools.append(max_workers)
            super().__init__(max_workers, **kwargs)

        def submit(self, fn, /, *args, **kwargs):
            return super().submit(contextvars.copy_context().run, fn, *args, **kwargs)

    for name, module in {
        "agent.auxiliary_client": types.SimpleNamespace(async_call_llm=llm),
        "agent.deadline": types.SimpleNamespace(run_bounded_async=bounded),
        "agent.daemon_pool": types.SimpleNamespace(DaemonThreadPoolExecutor=NativePool),
        "tools.context": types.SimpleNamespace(run_async=run_async),
    }.items():
        monkeypatch.setitem(sys.modules, name, module)

    provider = _FakeProvider("exa", can_extract=True)

    def search(query, limit):
        return {"success": True, "data": {"web": [_hit("https://example.org/doc", session.get(), query)]}}

    async def extract(urls, **kwargs):
        return [{"url": urls[0], "content": session.get()}]

    provider.search = search
    provider.extract = extract
    router = mod.XMuseWebResearchRouter(provider_lister=lambda: [provider], url_safety_fn=_public_only)
    result = router.research("technical docs")
    assert pools == [3] and bridges == ["test-session"] * 3
    assert [s for s, _ in calls] == ["test-session"] * 2
    assert [kw["task"] for _, kw in calls] == ["web_research", "web_research"]
    assert deadlines == [(15.0, "xmuse_web_research.plan"), (15.0, "xmuse_web_research.synthesis")]
    assert result["sources"][0]["title"] == result["sources"][0]["extracted_excerpt"] == "test-session"
    assert result["sources"][0]["snippet"] == "native" and result["synthesis"]["consensus_findings"] == ["confirmed"]


@pytest.mark.parametrize("stage", ["plan", "synthesis"])
def test_native_deadline_cancels_decision_and_returns_evidence(monkeypatch: pytest.MonkeyPatch, stage: str) -> None:
    mod = _load_plugin()
    cancelled = []

    async def llm(**kwargs):
        if stage == "synthesis" and ":plan]" in kwargs["messages"][0]["content"]:
            return json.dumps({"effective_mode": "technical", "extract_top_k": 0,
                               "queries": [{"provider": "exa", "query": "model"}]})
        try:
            await asyncio.sleep(2)
        except asyncio.CancelledError:
            cancelled.append(stage)
            raise

    async def bounded(coro, timeout, *, label):
        try:
            return types.SimpleNamespace(value=await asyncio.wait_for(coro, timeout), timed_out=False)
        except TimeoutError:
            return types.SimpleNamespace(value=None, timed_out=True)

    monkeypatch.setitem(sys.modules, "agent.auxiliary_client", types.SimpleNamespace(async_call_llm=llm))
    monkeypatch.setitem(sys.modules, "agent.deadline", types.SimpleNamespace(run_bounded_async=bounded))
    monkeypatch.setitem(sys.modules, "tools.context", types.SimpleNamespace(run_async=asyncio.run))
    provider = _FakeProvider("exa", search_results=[_hit("https://example.org/primary", "first-hand")])
    router = mod.XMuseWebResearchRouter(
        provider_lister=lambda: [provider], config={"decision_model": {"timeout_s": 0.06}},
    )
    result = router.research("api", max_extract_pages=0)
    assert cancelled == [stage] and result["decision_fallback_reason"] == f"{stage}_timeout"
    assert result["synthesis"] is None and result["sources"][0]["title"] == "first-hand"
    assert result["plan"]["source"] == ("rules" if stage == "plan" else "decision_model")


def test_async_extract_timeout_cancels_and_recovers(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_plugin()
    url = "https://example.org/doc"
    fallback = _FakeProvider("exa", can_extract=True, search_results=[_hit(url, "Doc")],
                             extract_results={url: {"url": url, "content": "recovered"}})
    fire = _FakeProvider("firecrawl", can_search=False, can_extract=True)
    cancelled = []

    async def slow(urls, **kwargs):
        try:
            await asyncio.sleep(2)
        except asyncio.CancelledError:
            cancelled.extend(urls)
            raise

    fire.extract = slow
    monkeypatch.setitem(sys.modules, "tools.context", types.SimpleNamespace(run_async=asyncio.run))
    start = time.monotonic()
    result = mod.XMuseWebResearchRouter(
        provider_lister=lambda: [fire, fallback], url_safety_fn=_public_only,
        config={"extract_timeout_s": 0.06, "decision_model": {"enabled": False}},
    ).research("q")
    assert cancelled == [url] and time.monotonic() - start < 1
    assert "timed out" in result["provider_status"]["firecrawl"]["extract_error"]
    assert result["sources"][0]["extracted_excerpt"] == "recovered"


def test_config_template_and_dockerfile_wire_plugin_without_changing_default_web_search() -> None:
    cfg = YAML(typ="safe").load(CONFIG_TMPL.read_text(encoding="utf-8"))
    assert "xmuse-web-research" in ((cfg.get("plugins") or {}).get("enabled") or [])
    web_cfg = cfg.get("web") or {}
    assert {"backend", "search_backend"}.isdisjoint(web_cfg)

    df = DOCKERFILE.read_text(encoding="utf-8")
    assert "/opt/hermes/plugins/xmuse-web-research" in df
    assert "COPY --chown=xmuse:xmuse plugins/xmuse-web-research /opt/hermes/plugins/xmuse-web-research" in df
    assert "xmuse_web_research" in df


def test_entrypoint_upgrades_legacy_config_idempotently(tmp_path: Path) -> None:
    legacy = tmp_path / "config.yaml"
    legacy.write_text(
        "memory:\n  memory_enabled: false\n  user_profile_enabled: false\n  nudge_interval: 0\n"
        "  provider: xmuse-memory-gbrain\nvault:\n  xmuse_vault:\n    enabled: true\n"
        "plugins:\n  enabled: [custom, xmuse-browser, xmuse-proxy-concord]\n"
        "  xmuse_web_research:\n    search_timeout_s: 7\nweb:\n  search_backend: tavily\n",
        encoding="utf-8",
    )
    env = {
        "HERMES_HOME": str(tmp_path), "HERMES_PYTHON": sys.executable,
        "XMUSE_MEMORY_PLUGIN_DIR": str(REPO_ROOT / "plugins" / "xmuse-memory-gbrain"),
        "XDG_RUNTIME_DIR": str(tmp_path / "runtime"), "API_SERVER_KEY": "unused",
    }
    command = ["sh", str(DOCKERFILE.with_name("entrypoint.sh")), "true"]
    expected = YAML(typ="safe").load(legacy)
    expected["plugins"]["enabled"].append("xmuse-web-research")
    subprocess.run(command, env=env, check=True)
    assert YAML(typ="safe").load(legacy) == expected
    first = legacy.read_bytes()
    subprocess.run(command, env=env, check=True)
    assert legacy.read_bytes() == first
