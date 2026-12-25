"""XMuse single-writer Hermes MemoryProvider plugin backed by GBrain HTTP MCP."""

from __future__ import annotations

import logging
import os
import threading
from abc import ABC, abstractmethod
from concurrent.futures import Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from typing import Any, Optional

from .client import DEFAULT_PREFETCH_TIMEOUT_S, DEFAULT_WRITE_TIMEOUT_S, GBrainHit, GBrainHttpClient
from .redact import redact_for_egress

logger = logging.getLogger(__name__)

PROVIDER_NAME = "xmuse-memory-gbrain"
_NON_PRIMARY_CONTEXTS = frozenset({"subagent", "flush"})
_DRAIN_TIMEOUT_S = 5.0

try:
    from agent.memory_provider import (
        MemoryProvider as _BaseMemoryProvider,
        RecallStatus,
        ctx_bound,
        is_trivial_prompt,
    )
except ImportError:
    @dataclass(frozen=True)
    class RecallStatus:  # type: ignore[no-redef]
        provider_label: str
        count: int
        glyph: str = ""

    class _BaseMemoryProvider(ABC):  # type: ignore[no-redef]
        @property
        @abstractmethod
        def name(self) -> str: ...

        @abstractmethod
        def is_available(self) -> bool: ...

        @abstractmethod
        def initialize(self, session_id: str, **kwargs: Any) -> None: ...

        @abstractmethod
        def get_tool_schemas(self) -> list[dict[str, Any]]: ...

    def ctx_bound(fn):  # type: ignore[no-redef]
        return fn

    def is_trivial_prompt(text: Optional[str]) -> bool:  # type: ignore[no-redef]
        stripped = (text or "").strip().lower()
        return not stripped or stripped.startswith("/") or stripped in {"hi", "hello", "ok", "thanks"}


def _read_secret_or_env(key: str, default: str = "") -> str:
    try:
        from agent.secret_scope import get_secret

        val = get_secret(key)
        if val:
            return str(val).strip()
    except Exception:
        pass
    return os.environ.get(key, default).strip()


def resolve_gbrain_token(explicit_token: str | None = None) -> str:
    """Resolve GBrain Bearer token from explicit arg, env/secret, or token file."""
    if explicit_token is not None:
        return explicit_token.strip()
    token = _read_secret_or_env("XMUSE_GBRAIN_TOKEN", "")
    if token:
        return token
    token_file = os.environ.get("XMUSE_GBRAIN_TOKEN_FILE", "").strip()
    if token_file:
        try:
            with open(token_file, "r", encoding="utf-8") as fh:
                file_tok = fh.read().strip()
            if file_tok:
                return file_tok
        except OSError:
            pass
    return ""


def assert_builtin_memory_disabled(config: dict[str, Any]) -> None:
    """Enforce I1 single-writer invariant: Hermes built-in mutable memory must stay off."""
    mem = config.get("memory") if isinstance(config, dict) else None
    if not isinstance(mem, dict):
        raise ValueError("I1 violation: missing 'memory' section in Hermes config")
    if mem.get("memory_enabled") is not False:
        raise ValueError("I1 violation: memory.memory_enabled must be false")
    if mem.get("user_profile_enabled") is not False:
        raise ValueError("I1 violation: memory.user_profile_enabled must be false")
    nudge = mem.get("nudge_interval")
    if not isinstance(nudge, int) or isinstance(nudge, bool) or nudge != 0:
        raise ValueError("I1 violation: memory.nudge_interval must be 0")


def format_recall_block(hits: list[GBrainHit]) -> str:
    if not hits:
        return ""
    lines = ["[GBrain Recalled Memory]"]
    for idx, hit in enumerate(hits, start=1):
        lines.append(f"{idx}. ({hit.slug}, score={hit.score:.2f}) {hit.snippet}")
    return "\n".join(lines)


class XMuseGBrainMemoryProvider(_BaseMemoryProvider):
    """Hermes MemoryProvider routing all long-term reads/writes exclusively to GBrain HTTP."""

    def __init__(
        self,
        *,
        gbrain_url: str | None = None,
        token: str | None = None,
        prefetch_timeout_s: float = DEFAULT_PREFETCH_TIMEOUT_S,
        write_timeout_s: float = DEFAULT_WRITE_TIMEOUT_S,
        search_limit: int = 8,
    ) -> None:
        self._explicit_url = gbrain_url
        self._explicit_token = token
        self._prefetch_timeout_s = max(0.05, min(float(prefetch_timeout_s), DEFAULT_PREFETCH_TIMEOUT_S))
        self._write_timeout_s = float(write_timeout_s)
        self._search_limit = max(1, int(search_limit))

        self._hermes_home: str = ""
        self._session_id: str = ""
        self._platform: str = "web"
        self._agent_context: str = "primary"
        self._client: GBrainHttpClient | None = None
        self._executor: ThreadPoolExecutor | None = None
        self._lock = threading.Lock()
        self._pending: set[Future[Any]] = set()
        self._last_recall_status: RecallStatus | None = None
        self._last_hits_by_session: dict[str, list[GBrainHit]] = {}
        self._closed = False

    @property
    def name(self) -> str:
        return PROVIDER_NAME

    def _resolve_url(self) -> str:
        if self._explicit_url is not None:
            return self._explicit_url.strip()
        return os.environ.get("XMUSE_GBRAIN_URL", "http://xmuse-gbrain:3131").strip()

    def _resolve_token(self) -> str:
        return resolve_gbrain_token(self._explicit_token)

    def is_available(self) -> bool:
        return bool(self._resolve_url())

    def unavailable_reason(self) -> str:
        return "Set XMUSE_GBRAIN_URL (e.g. http://xmuse-gbrain:3131) to enable xmuse-memory-gbrain."

    def initialize(self, session_id: str, **kwargs: Any) -> None:
        config = kwargs.get("config")
        if isinstance(config, dict):
            assert_builtin_memory_disabled(config)
        self._session_id = str(session_id or "")
        self._hermes_home = str(kwargs.get("hermes_home") or "")
        self._platform = str(kwargs.get("platform") or "web")
        self._agent_context = str(kwargs.get("agent_context") or "primary")
        self._client = GBrainHttpClient(self._resolve_url(), token=self._resolve_token())
        self._executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="xmuse-gbrain")
        self._closed = False

    def get_tool_schemas(self) -> list[dict[str, Any]]:
        # I1 invariant: never expose raw GBrain MCP write tools directly to the LLM.
        return []

    def recall_status(self) -> Optional[RecallStatus]:
        with self._lock:
            return self._last_recall_status

    def last_recalled_hits(self, session_id: str = "") -> list[GBrainHit]:
        key = session_id or self._session_id
        with self._lock:
            return list(self._last_hits_by_session.get(key, []))

    def prefetch(self, query: str, *, session_id: str = "") -> str:
        with self._lock:
            self._last_recall_status = None
        if self._closed or self._client is None or is_trivial_prompt(query):
            return ""

        scrubbed_query = redact_for_egress(query, urls=True).strip()
        if not scrubbed_query:
            return ""

        try:
            hits = self._client.search(
                scrubbed_query,
                limit=self._search_limit,
                timeout_s=self._prefetch_timeout_s,
            )
        except Exception as exc:
            logger.warning("xmuse-memory-gbrain prefetch degraded: %s", exc)
            return ""

        sid = session_id or self._session_id
        with self._lock:
            self._last_hits_by_session[sid] = hits
            self._last_recall_status = (
                RecallStatus(provider_label="GBrain", count=len(hits)) if hits else None
            )
        return format_recall_block(hits)

    def sync_turn(
        self,
        user_content: str,
        assistant_content: str,
        *,
        session_id: str = "",
        messages: Optional[list[dict[str, Any]]] = None,
        turn_author: Optional[dict[str, Any]] = None,
    ) -> None:
        del messages, turn_author
        if self._closed or self._client is None or self._executor is None:
            return
        if self._agent_context in _NON_PRIMARY_CONTEXTS:
            return

        scrubbed_user = redact_for_egress(user_content or "", urls=True).strip()
        scrubbed_assistant = redact_for_egress(assistant_content or "", urls=True).strip()
        if not scrubbed_user and not scrubbed_assistant:
            return

        sid = session_id or self._session_id or "default"
        client = self._client
        platform = self._platform
        timeout_s = self._write_timeout_s

        def _persist() -> None:
            try:
                client.put_turn_page(
                    session_id=sid,
                    user_content=scrubbed_user,
                    assistant_content=scrubbed_assistant,
                    platform=platform,
                    timeout_s=timeout_s,
                )
            except Exception as exc:
                logger.warning("xmuse-memory-gbrain sync_turn failed for %s: %s", sid, exc)

        fut = self._executor.submit(ctx_bound(_persist))
        with self._lock:
            self._pending.add(fut)
        fut.add_done_callback(self._on_write_done)

    def _on_write_done(self, fut: Future[Any]) -> None:
        with self._lock:
            self._pending.discard(fut)

    def flush_pending(self, *, timeout_s: float = _DRAIN_TIMEOUT_S) -> None:
        with self._lock:
            pending = list(self._pending)
        if pending:
            wait(pending, timeout=timeout_s)

    def shutdown(self) -> None:
        if self._closed:
            return
        self._closed = True
        self.flush_pending(timeout_s=_DRAIN_TIMEOUT_S)
        if self._executor is not None:
            self._executor.shutdown(wait=False)
            self._executor = None


def register(ctx: Any) -> XMuseGBrainMemoryProvider:
    """Hermes plugin entry point — always constructs a fresh per-profile provider instance."""
    provider = XMuseGBrainMemoryProvider()
    ctx.register_memory_provider(provider)
    return provider
