"""Multi-source web research execution: dynamic registry discovery, RRF fusion, and policy/SSRF-gated extraction."""

from __future__ import annotations

import concurrent.futures
import contextvars
import inspect
import logging
import time
from collections.abc import Callable, Iterator, Mapping
from typing import Any

from .config import (
    ALLOWED_MODES,
    DEFAULT_MAX_EXTRACT_PAGES,
    DEFAULT_MAX_RESULTS,
    EXCLUDED_PROVIDERS,
    MAX_CONCURRENT_SEARCH_PROVIDERS,
    MAX_EXCERPT_CHARS,
    MAX_EXTRACT_PAGES_CAP,
    MAX_QUERY_CHARS,
    MAX_RESULTS_CAP,
    MAX_SNIPPET_CHARS,
    MIN_EXTRACT_PAGES,
    MIN_MAX_RESULTS,
    RRF_K,
    ProviderInfo,
    ResearchConfig,
    ResearchPlan,
    clamp_int,
    clean_text,
    default_url_safety_check,
    default_website_policy_check,
    load_research_config,
    normalize_url,
    parse_research_config,
    redact_payload,
    redact_text,
    resolve_env_secret,
    sanitize_raw_url,
)
from .planner import (
    build_plan,
    pick_from,
    run_async_coro,
    run_bounded_daemon,
    synthesize_with_model,
)

logger = logging.getLogger(__name__)


def _safe_bool(obj: Any, method: str, default: bool = False) -> bool:
    fn = getattr(obj, method, None)
    if not callable(fn):
        return default
    try:
        return bool(fn())
    except Exception:  # noqa: BLE001 - 第三方能力探测失败仅排除此能力。
        logger.debug("Provider capability check failed: %s", method)
        return False


def _default_list_providers() -> list[Any]:
    try:
        from tools.web_tools import _ensure_web_plugins_loaded

        _ensure_web_plugins_loaded()
    except ImportError:
        logger.debug("Web plugin discovery skipped")
    try:
        from agent.web_search_registry import list_providers

        return list(list_providers() or [])
    except ImportError:
        logger.debug("web_search_registry.list_providers failed")
        return []


def _provider_info(provider: Any) -> ProviderInfo | None:
    name = str(getattr(provider, "name", "") or "").strip().lower()
    if not name or name in EXCLUDED_PROVIDERS:
        return None
    keyed = _safe_bool(provider, "is_available")
    if not keyed and not _safe_bool(provider, "is_keyless_available"):
        return None
    display = str(getattr(provider, "display_name", name) or name)
    return ProviderInfo(name=name, display_name=display, provider=provider, keyed=keyed)


def _parse_search_response(resp: Any) -> tuple[list[dict[str, Any]], str]:
    """Read search hits and the actual responder from the Hermes result envelope."""
    if not isinstance(resp, dict):
        raise TypeError("Invalid provider search response")
    if resp.get("success") is not True:
        raise ValueError(resp.get("error") or "Provider search returned success=False")
    data = resp.get("data")
    served_by = ""
    if isinstance(data, dict):
        served_by = str(data.get("served_by") or "").strip().lower()
        raw = data.get("web") if isinstance(data.get("web"), list) else data.get("results")
    elif isinstance(data, list):
        raw = data
    else:
        raw = resp.get("results")
    items = [i for i in raw if isinstance(i, dict)] if isinstance(raw, list) else []
    return items, served_by


def _search_completions(
    pending: dict[concurrent.futures.Future, str],
    status: dict[str, dict[str, Any]],
    deadline: float,
    extra_secrets: tuple[str, ...],
) -> Iterator[tuple[str, list[dict[str, Any]] | None]]:
    while pending:
        # 切源会新增 Future，每次按原截止时间重建迭代器。
        remaining = max(0.0, deadline - time.monotonic())
        try:
            future = next(concurrent.futures.as_completed(pending, timeout=remaining))
        except concurrent.futures.TimeoutError:
            for future, name in pending.items():
                future.cancel()
                status[name].update(status="failed", error="search timed out")
            return
        name = pending.pop(future)
        entry = status[name]
        try:
            items, served_by = _parse_search_response(future.result())
        except Exception as exc:  # noqa: BLE001 - 第三方异常和失败回执都需触发有界切源。
            error = redact_text(str(exc) or "search failed", extra_secrets=extra_secrets)
            entry.update(status="failed", error=error)
            yield name, None
            continue
        entry.update(status="ok", result_count=len(items))
        if served_by and served_by != name:
            entry["served_by"] = served_by
        yield name, items


def _backup_provider(name: str, pool: Mapping[str, ProviderInfo], attempted: set[str], cfg: ResearchConfig) -> str | None:
    if len(attempted) >= MAX_CONCURRENT_SEARCH_PROVIDERS:
        return None
    groups = (cfg.broad_primary, cfg.semantic_primary, cfg.independent_verify)
    preferred = [p for group in groups if name in group for p in group]
    preferred.extend(p for group in groups for p in group)
    return pick_from(preferred + sorted(pool), pool, attempted)


def _merge_hit(
    row: dict[str, Any], item: dict[str, Any], provider: str, rank: int, extra_secrets: tuple[str, ...],
) -> None:
    # 多次代答时同一个实际供应源只取最佳名次。
    ranks = row["_ranks"]
    ranks[provider] = min(rank, ranks.get(provider, rank))
    if not row["title"]:
        row["title"] = clean_text(item.get("title"), 240, extra_secrets=extra_secrets)
    text = item.get("description") or item.get("snippet") or item.get("content")
    snippet = clean_text(text, MAX_SNIPPET_CHARS, extra_secrets=extra_secrets)
    if snippet:
        row["provider_snippets"].setdefault(provider, snippet)
        if len(snippet) > len(row["snippet"]):
            row["snippet"] = snippet


def _is_policy_rejection(item: Mapping[str, Any]) -> bool:
    if item.get("blocked_by_policy") or item.get("status") == "policy_blocked":
        return True
    error = str(item.get("error") or "").lower()
    return any(marker in error for marker in ("website policy", "blocked by policy", "policy_blocked"))


def _parse_extract_response(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        if raw.get("error") or _is_policy_rejection(raw) or "url" in raw:
            return raw
        raw = raw.get("data", raw.get("results"))
    if isinstance(raw, list) and raw and isinstance(raw[0], dict):
        return raw[0]
    return {"error": "Missing extract response"}


def _invoke_extract(provider: Any, url: str, timeout_s: float) -> dict[str, Any]:
    # Firecrawl 拒绝重定向时只回传最终地址，逐页调用才能把拒绝绑定到原请求。
    deadline = time.monotonic() + timeout_s
    try:
        if inspect.iscoroutinefunction(provider.extract):
            raw = provider.extract([url], format="markdown")
        else:
            raw = run_bounded_daemon(lambda: provider.extract([url], format="markdown"), timeout_s)
        if inspect.isawaitable(raw):
            raw = run_async_coro(raw, timeout_s=max(0.0, deadline - time.monotonic()))
        return _parse_extract_response(raw)
    except TimeoutError:
        return {"error": f"extract timed out after {timeout_s:g}s"}
    except Exception as exc:  # noqa: BLE001 - 第三方抽取异常也需先识别策略拒绝。
        return {"error": str(exc)}


def _record_extract(
    entry: dict[str, Any], outcome: str, error: Any, extra_secrets: tuple[str, ...],
) -> None:
    if error:
        entry["extract_error"] = clean_text(error, 300, extra_secrets=extra_secrets)
    if outcome == "ok":
        entry["extracted_count"] = entry.get("extracted_count", 0) + 1
    entry["extract_status"] = "ok" if entry.get("extracted_count") else outcome
    if entry["role"] == "extract":
        entry["status"] = entry["extract_status"]


def _input_error(question: str, mode: str) -> dict[str, Any] | None:
    if not question:
        return {"ok": False, "error": "InvalidQuestion", "message": "question must be a non-empty string"}
    if not isinstance(mode, str) or mode.strip() not in ALLOWED_MODES:
        return {
            "ok": False,
            "error": "InvalidMode",
            "message": f"Unsupported mode, expected one of {sorted(ALLOWED_MODES)}",
            "allowed_modes": sorted(ALLOWED_MODES),
        }
    return None


class XMuseWebResearchRouter:
    """Orchestrates multi-source web search, RRF fusion, policy/SSRF-gated extraction, and synthesis."""

    def __init__(
        self,
        *,
        provider_lister: Callable[[], list[Any]] | None = None,
        decision_fn: Callable[[str, list[dict[str, str]], float], str] | None = None,
        url_safety_fn: Callable[[str], bool] | None = None,
        website_policy_fn: Callable[[str], dict[str, Any] | None] | None = None,
        config: Mapping[str, Any] | None = None,
    ) -> None:
        self._provider_lister = provider_lister or _default_list_providers
        self._decision_fn = decision_fn
        self._url_safety_fn = url_safety_fn or default_url_safety_check
        self._website_policy_fn = website_policy_fn or default_website_policy_check
        self._config_override = parse_research_config(config) if config is not None else None

    def _discover_providers(
        self,
    ) -> tuple[dict[str, ProviderInfo], dict[str, ProviderInfo], dict[str, ProviderInfo]]:
        """Discover live providers: keyed preferred over keyless, excluding xai and openai-native."""
        keyed_search, keyless_search = {}, {}
        keyed_extract, keyless_extract = {}, {}
        for prov in self._provider_lister():
            info = _provider_info(prov)
            if info is None:
                continue
            if _safe_bool(prov, "supports_search", default=True):
                search = keyed_search if info.keyed else keyless_search
                search[info.name] = info
            if _safe_bool(prov, "supports_extract"):
                extract = keyed_extract if info.keyed else keyless_extract
                extract[info.name] = info
        return keyed_search or keyless_search, keyed_search, keyed_extract or keyless_extract

    def _run_search_phase(
        self,
        plan: ResearchPlan,
        limit: int,
        active_search: Mapping[str, ProviderInfo],
        keyed_search: Mapping[str, ProviderInfo],
        cfg: ResearchConfig,
        extra_secrets: tuple[str, ...],
    ) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]], int]:
        status: dict[str, dict[str, Any]] = {}
        hits: dict[str, list[dict[str, Any]]] = {}
        pending: dict[concurrent.futures.Future, str] = {}
        try:
            from agent.daemon_pool import DaemonThreadPoolExecutor as SearchPool
        except ImportError:
            from concurrent.futures import ThreadPoolExecutor as SearchPool

        pool = SearchPool(max_workers=MAX_CONCURRENT_SEARCH_PROVIDERS, thread_name_prefix="xmuse-wr-search")
        deadline = time.monotonic() + cfg.search_timeout_s

        def submit(name: str, query: str, failed: str | None = None) -> None:
            info = active_search[name]
            entry = status[name] = {
                "role": "primary", "tier": info.tier,
                "query": query, "result_count": 0,
            }
            if failed:
                entry.update(role="failover", failover_for=failed)
            ctx = contextvars.copy_context()
            pending[pool.submit(ctx.run, info.provider.search, query, limit)] = name

        try:
            for pq in plan.queries:
                submit(pq.provider, pq.query)
            for name, items in _search_completions(pending, status, deadline, extra_secrets):
                if items is not None:
                    hits[name] = items
                    continue
                entry = status[name]
                if entry["role"] == "primary" and time.monotonic() < deadline:
                    backup = _backup_provider(name, keyed_search, set(status), cfg)
                    if backup:
                        submit(backup, entry["query"], name)
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

        # 按计划顺序合并，避免网络快慢影响证据顺序。
        responses = [(status[n].get("served_by", n), hits[n]) for n in status if n in hits]
        return status, self._fuse_results(responses, extra_secrets), len(hits)

    @staticmethod
    def _fuse_results(
        responses: list[tuple[str, list[dict[str, Any]]]], extra_secrets: tuple[str, ...]
    ) -> list[dict[str, Any]]:
        merged: dict[str, dict[str, Any]] = {}
        for provider, items in responses:
            seen: set[str] = set()
            for item in items:
                link = str(item.get("url") or item.get("href") or "")
                raw = sanitize_raw_url(link, extra_secrets=extra_secrets)
                url = normalize_url(raw)
                if not url:
                    continue
                row = merged.setdefault(url, {
                    "url": url, "raw_urls": [], "title": "", "snippet": "", "extracted_excerpt": "",
                    "provider_snippets": {}, "_ranks": {},
                })
                if raw not in row["raw_urls"]:
                    row["raw_urls"].append(raw)
                if url in seen:
                    continue
                seen.add(url)
                _merge_hit(row, item, provider, len(seen), extra_secrets)

        sources = list(merged.values())
        for row in sources:
            ranks = row["_ranks"]
            row["matched_providers"] = sorted(ranks)
            row["consensus"] = len(ranks) >= 2
            row["rrf_score"] = round(sum(1.0 / (RRF_K + rank) for rank in ranks.values()), 6)
        sources.sort(key=lambda s: (not s["consensus"], -s["rrf_score"], min(s["_ranks"].values()), s["url"]))
        for row in sources:
            del row["_ranks"]
        return sources

    def _access_denial(self, url: str) -> str | None:
        if not self._url_safety_fn(url):
            return "ssrf_blocked"
        if self._website_policy_fn(url):
            return "policy_blocked"
        return None

    def _extract_top_sources(
        self,
        sources: list[dict[str, Any]],
        extract_top_k: int,
        active_extract: Mapping[str, ProviderInfo],
        status: dict[str, dict[str, Any]],
        cfg: ResearchConfig,
        extra_secrets: tuple[str, ...],
    ) -> None:
        order = dict.fromkeys((*cfg.extract_preferred, *sorted(active_extract)))
        extractors = [active_extract[name] for name in order if name in active_extract]
        for source in sources:
            if extract_top_k <= 0:
                break
            if denied := self._access_denial(source["url"]):
                source["extract_status"] = denied
                continue
            extract_top_k -= 1
            for info in extractors:
                entry = status.setdefault(info.name, {"tier": info.tier, "role": "extract"})
                item = _invoke_extract(info.provider, source["url"], cfg.extract_timeout_s)
                outcome = self._apply_extract(source, item, info.name, extra_secrets)
                source["extract_status"] = outcome
                _record_extract(entry, outcome, item.get("error"), extra_secrets)
                if outcome != "failed":
                    break

    def _extract_denial(self, url: str, item: dict[str, Any], extra_secrets: tuple[str, ...]) -> str | None:
        if _is_policy_rejection(item):
            return "policy_blocked"
        meta = item.get("metadata")
        final = meta.get("url") if isinstance(meta, Mapping) else None
        for target in dict.fromkeys((item.get("url"), final)):
            if target and target != url:
                clean_target = sanitize_raw_url(target, extra_secrets=extra_secrets)
                if denied := self._access_denial(clean_target):
                    return denied
        return None

    def _apply_extract(
        self, source: dict[str, Any], item: dict[str, Any], provider: str, extra_secrets: tuple[str, ...]
    ) -> str:
        if denied := self._extract_denial(source["url"], item, extra_secrets):
            return denied
        if item.get("error"):
            return "failed"
        body = clean_text(item.get("content") or item.get("raw_content"), MAX_EXCERPT_CHARS, extra_secrets=extra_secrets)
        if not body:
            return "failed"
        source["extracted_excerpt"] = body
        source["extracted_by"] = provider
        if not source["title"]:
            source["title"] = clean_text(item.get("title"), 240, extra_secrets=extra_secrets)
        return "ok"

    def research(
        self,
        question: str,
        *,
        mode: str = "auto",
        context: str = "",
        max_results: int = DEFAULT_MAX_RESULTS,
        max_extract_pages: int = DEFAULT_MAX_EXTRACT_PAGES,
    ) -> dict[str, Any]:
        """Execute multi-source web research and always return primary sources plus optional synthesis."""
        cfg = self._config_override or load_research_config()
        resolved_dm_key = resolve_env_secret(cfg.decision_model.api_key_env)
        extra_secrets = (resolved_dm_key,) if resolved_dm_key else ()
        safe_q = clean_text(question, MAX_QUERY_CHARS, extra_secrets=extra_secrets) if isinstance(question, str) else ""
        if error := _input_error(safe_q, mode):
            return error

        safe_ctx = redact_text(context if isinstance(context, str) else "", extra_secrets=extra_secrets)

        req_mode = mode.strip()
        limit = clamp_int(max_results, DEFAULT_MAX_RESULTS, MIN_MAX_RESULTS, MAX_RESULTS_CAP)
        max_extract = clamp_int(
            max_extract_pages, DEFAULT_MAX_EXTRACT_PAGES, MIN_EXTRACT_PAGES, MAX_EXTRACT_PAGES_CAP
        )
        active_search, keyed_search, active_extract = self._discover_providers()
        available = {"search": sorted(active_search), "extract": sorted(active_extract)}

        if not active_search:
            return redact_payload(
                {
                    "ok": False,
                    "error": "NoSearchProviderAvailable",
                    "message": "No available web search providers found in Hermes web_search_registry.",
                    "question": safe_q,
                    "mode": req_mode,
                    "plan": None,
                    "decision_model_used": False,
                    "decision_fallback_reason": None,
                    "available_providers": available,
                    "provider_status": {},
                    "consensus_count": 0,
                    "sources": [],
                    "synthesis": None,
                },
                extra_secrets=extra_secrets,
            )

        plan, plan_error = build_plan(
            safe_q,
            safe_ctx,
            req_mode,
            max_extract,
            active_search,
            cfg,
            decision_fn=self._decision_fn,
            decision_key=resolved_dm_key,
        )
        provider_status, merged, ok_calls = self._run_search_phase(
            plan, limit, active_search, keyed_search, cfg, extra_secrets
        )
        sources = merged[:limit]
        self._extract_top_sources(sources, plan.extract_top_k, active_extract, provider_status, cfg, extra_secrets)

        synthesis, synth_error = synthesize_with_model(
            safe_q,
            plan.effective_mode,
            sources,
            cfg,
            plan_error=plan_error,
            decision_fn=self._decision_fn,
            decision_key=resolved_dm_key,
        )

        envelope: dict[str, Any] = {
            "ok": ok_calls > 0,
            "question": safe_q,
            "mode": plan.effective_mode,
            "plan": {
                "source": plan.source,
                "effective_mode": plan.effective_mode,
                "queries": [{"provider": pq.provider, "query": pq.query} for pq in plan.queries],
                "extract_top_k": plan.extract_top_k,
            },
            "decision_model_used": plan.source == "decision_model" or synthesis is not None,
            "decision_fallback_reason": "; ".join(filter(None, (plan_error, synth_error))) or None,
            "available_providers": available,
            "provider_status": provider_status,
            "consensus_count": sum(s["consensus"] for s in sources),
            "sources": sources,
            "synthesis": synthesis,
        }
        if ok_calls == 0:
            envelope["error"] = "AllSearchProvidersFailed"
            envelope["message"] = "All attempted web search providers failed."
        return redact_payload(envelope, extra_secrets=extra_secrets)
