"""XMuse Multi-Source Web Research Hermes standalone plugin (stdlib-only + Hermes registry)."""  # noqa: N999 - Hermes 使用插件目录名。

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from .config import (
    ALLOWED_MODES,
    DEFAULT_EXTRACT_TIMEOUT_S,
    DEFAULT_MAX_EXTRACT_PAGES,
    DEFAULT_MAX_RESULTS,
    DEFAULT_ROLE_PREFERENCES,
    DEFAULT_SEARCH_TIMEOUT_S,
    EXCLUDED_PROVIDERS,
    MAX_CONCURRENT_SEARCH_PROVIDERS,
    MAX_EXTRACT_PAGES_CAP,
    MAX_RESULTS_CAP,
    DecisionModelConfig,
    ResearchConfig,
    default_url_safety_check,
    default_website_policy_check,
    load_research_config,
    normalize_url,
    redact_payload,
    redact_text,
)
from .router import XMuseWebResearchRouter

ALLOWED_TOOL_NAMES = frozenset({"web_research"})


def _wrap_tool(fn: Callable[[dict[str, Any]], dict[str, Any]]) -> Callable[..., str]:
    def _handler(args: dict[str, Any], **_: Any) -> str:
        try:
            return json.dumps(fn(args or {}), ensure_ascii=False)
        except Exception as exc:  # noqa: BLE001 - 工具边界仅返回错误类型，避免透出供应源异常正文。
            return json.dumps(
                {"ok": False, "error": type(exc).__name__, "message": "Web research failed"},
                ensure_ascii=False,
            )

    return _handler


def register(ctx: Any, *, router: XMuseWebResearchRouter | None = None) -> None:
    """Hermes plugin entry point registering ONLY the `web_research` orchestration tool."""
    orchestrator = router if router is not None else XMuseWebResearchRouter()
    if not hasattr(ctx, "register_tool"):
        return

    schema: dict[str, Any] = {
        "name": "web_research",
        "description": (
            "Run multi-source web research across dynamically available Hermes web search providers "
            "(parallel search with URL normalization + RRF consensus fusion, SSRF/policy-gated page extraction, "
            "and optional cross-source synthesis). Leaves single-source `web_search` untouched."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "question": {
                    "type": "string",
                    "description": "Research question or topic to investigate across multiple web sources.",
                },
                "mode": {
                    "type": "string",
                    "enum": ["auto", "broad", "technical", "verify"],
                    "default": "auto",
                    "description": (
                        "Research strategy: 'auto' (model/rule selection), 'broad' (multi-angle breadth), "
                        "'technical' (primary docs/code/papers), or 'verify' (independent cross-check)."
                    ),
                },
                "context": {
                    "type": "string",
                    "default": "",
                    "description": "Optional brief context (truncated to 800 chars) to sharpen query planning.",
                },
                "max_results": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_RESULTS_CAP,
                    "default": DEFAULT_MAX_RESULTS,
                    "description": "Maximum fused results (clamped to 1..10, default 5).",
                },
                "max_extract_pages": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": MAX_EXTRACT_PAGES_CAP,
                    "default": DEFAULT_MAX_EXTRACT_PAGES,
                    "description": "Maximum top-ranked safe URLs to extract markdown excerpts from (clamped to 0..3, default 2).",
                },
            },
            "required": ["question"],
        },
    }

    ctx.register_tool(
        name="web_research",
        toolset="xmuse-web-research",
        schema=schema,
        handler=_wrap_tool(
            lambda a: orchestrator.research(
                a.get("question", ""),
                mode=a.get("mode", "auto"),
                context=a.get("context", ""),
                max_results=a.get("max_results", DEFAULT_MAX_RESULTS),
                max_extract_pages=a.get("max_extract_pages", DEFAULT_MAX_EXTRACT_PAGES),
            )
        ),
    )


__all__ = [
    "ALLOWED_MODES",
    "ALLOWED_TOOL_NAMES",
    "DEFAULT_EXTRACT_TIMEOUT_S",
    "DEFAULT_MAX_EXTRACT_PAGES",
    "DEFAULT_MAX_RESULTS",
    "DEFAULT_ROLE_PREFERENCES",
    "DEFAULT_SEARCH_TIMEOUT_S",
    "EXCLUDED_PROVIDERS",
    "MAX_CONCURRENT_SEARCH_PROVIDERS",
    "MAX_EXTRACT_PAGES_CAP",
    "MAX_RESULTS_CAP",
    "DecisionModelConfig",
    "ResearchConfig",
    "XMuseWebResearchRouter",
    "default_url_safety_check",
    "default_website_policy_check",
    "load_research_config",
    "normalize_url",
    "redact_payload",
    "redact_text",
    "register",
]
