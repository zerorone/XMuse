"""XMuse single-writer Hermes MemoryProvider plugin backed by GBrain HTTP MCP."""

from __future__ import annotations

import hashlib
import logging
import os
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from .client import DEFAULT_PREFETCH_TIMEOUT_S, DEFAULT_WRITE_TIMEOUT_S, GBrainHit, GBrainHttpClient
from .redact import redact_for_egress

logger = logging.getLogger(__name__)

PROVIDER_NAME = "xmuse-memory-gbrain"

try:
    from agent.memory_provider import (
        MemoryProvider as _BaseMemoryProvider,
        RecallStatus,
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


def resolve_gbrain_token(
    explicit_token: str | None = None,
    *,
    token_file_override: str | None = None,
) -> str:
    """Resolve GBrain Bearer token from explicit arg, env/secret, or token file."""
    if explicit_token is not None:
        return explicit_token.strip()
    token = _read_secret_or_env("XMUSE_GBRAIN_TOKEN", "")
    if token:
        return token
    token_file = (
        token_file_override
        if token_file_override is not None
        else os.environ.get("XMUSE_GBRAIN_TOKEN_FILE", "")
    ).strip()
    if token_file:
        try:
            file_tok = Path(token_file).read_text(encoding="utf-8").strip()
            if file_tok:
                return file_tok
        except OSError:
            pass
    return ""


def load_yaml_mapping(yaml_text: str) -> dict[str, Any]:
    """Parse YAML via Hermes hermes_yaml (Python 3.14 ruamel.yaml) with PyYAML fallback."""
    try:
        from hermes_yaml import safe_load as hermes_safe_load

        data = hermes_safe_load(yaml_text)
        return data if isinstance(data, dict) else {}
    except ImportError:
        pass
    try:
        from ruamel.yaml import YAML

        data = YAML(typ="safe").load(yaml_text)
        return data if isinstance(data, dict) else {}
    except ImportError:
        pass
    import yaml

    data = yaml.safe_load(yaml_text)
    return data if isinstance(data, dict) else {}


def assert_builtin_memory_disabled(config: dict[str, Any]) -> None:
    """Enforce I1 single-writer invariant: built-in mutable memory off, provider exclusively xmuse-memory-gbrain."""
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
    provider = mem.get("provider")
    if provider != PROVIDER_NAME:
        raise ValueError(f"I1 violation: memory.provider must be '{PROVIDER_NAME}', got {provider!r}")


def _derive_profile_slug(hermes_home: str) -> str:
    raw = (hermes_home or "").strip()
    if not raw:
        return ""
    resolved = str(Path(raw).expanduser().resolve())
    digest = hashlib.sha256(resolved.encode("utf-8")).hexdigest()[:10]
    leaf = Path(resolved).name or "default"
    return f"{leaf}-{digest}"


def format_recall_block(hits: list[GBrainHit]) -> str:
    if not hits:
        return ""
    lines = ["[GBrain Recalled Memory]"]
    for idx, hit in enumerate(hits, start=1):
        lines.append(f"{idx}. ({hit.slug}, score={hit.score:.2f}) {hit.snippet}")
    return "\n".join(lines)


class XMuseGBrainMemoryProvider(_BaseMemoryProvider):
    """Hermes MemoryProvider routing all long-term reads/writes exclusively to GBrain HTTP.

    Hermes MemoryManager.sync_all() already executes sync_turn on a single serialized
    background worker thread; keeping sync_turn synchronous inside the provider preserves
    strict turn ordering and lets Hermes track/drain real in-flight writes directly.
    """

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
        self._profile_slug: str = ""
        self._session_id: str = ""
        self._platform: str = "web"
        self._agent_context: str = "primary"
        self._client: GBrainHttpClient | None = None
        self._lock = threading.Lock()
        self._last_recall_status: RecallStatus | None = None
        self._closed = False

    @property
    def name(self) -> str:
        return PROVIDER_NAME

    def _resolve_url(self, config_gbrain: dict[str, Any] | None = None) -> str:
        if self._explicit_url is not None:
            return self._explicit_url.strip()
        env_url = os.environ.get("XMUSE_GBRAIN_URL", "").strip()
        if env_url:
            return env_url
        if isinstance(config_gbrain, dict) and isinstance(config_gbrain.get("url"), str):
            cfg_url = config_gbrain["url"].strip()
            if cfg_url:
                return cfg_url
        return "http://xmuse-gbrain:3131"

    def _resolve_token(self, config_gbrain: dict[str, Any] | None = None) -> str:
        token_file_override: str | None = None
        if isinstance(config_gbrain, dict) and isinstance(config_gbrain.get("token_file"), str):
            token_file_override = config_gbrain["token_file"]
        return resolve_gbrain_token(self._explicit_token, token_file_override=token_file_override)

    def _load_profile_config(self, hermes_home: str, explicit_config: Any) -> dict[str, Any] | None:
        if isinstance(explicit_config, dict):
            return explicit_config
        if hermes_home:
            cfg_path = Path(hermes_home) / "config.yaml"
            if cfg_path.is_file():
                try:
                    return load_yaml_mapping(cfg_path.read_text(encoding="utf-8"))
                except Exception as exc:
                    raise ValueError(f"Failed to parse {cfg_path}: {exc}") from exc
        return None

    def is_available(self) -> bool:
        return bool(self._resolve_url())

    def unavailable_reason(self) -> str:
        return "Set XMUSE_GBRAIN_URL (e.g. http://xmuse-gbrain:3131) to enable xmuse-memory-gbrain."

    def initialize(self, session_id: str, **kwargs: Any) -> None:
        hermes_home = str(kwargs.get("hermes_home") or "")
        cfg = self._load_profile_config(hermes_home, kwargs.get("config"))
        gbrain_cfg: dict[str, Any] | None = None
        if isinstance(cfg, dict):
            assert_builtin_memory_disabled(cfg)
            mem = cfg.get("memory")
            if isinstance(mem, dict) and isinstance(mem.get("gbrain"), dict):
                gbrain_cfg = mem["gbrain"]
                if "prefetch_timeout_s" in gbrain_cfg:
                    self._prefetch_timeout_s = max(
                        0.05, min(float(gbrain_cfg["prefetch_timeout_s"]), DEFAULT_PREFETCH_TIMEOUT_S)
                    )
                if "search_limit" in gbrain_cfg:
                    self._search_limit = max(1, int(gbrain_cfg["search_limit"]))

        self._session_id = str(session_id or "")
        self._hermes_home = hermes_home
        self._profile_slug = _derive_profile_slug(hermes_home)
        self._platform = str(kwargs.get("platform") or "web")
        self._agent_context = str(kwargs.get("agent_context") or "primary")
        self._client = GBrainHttpClient(
            self._resolve_url(gbrain_cfg),
            token=self._resolve_token(gbrain_cfg),
        )
        self._closed = False

    def get_tool_schemas(self) -> list[dict[str, Any]]:
        # I1 invariant: never expose raw GBrain MCP write tools directly to the LLM.
        return []

    def recall_status(self) -> Optional[RecallStatus]:
        with self._lock:
            return self._last_recall_status

    def prefetch(self, query: str, *, session_id: str = "") -> str:
        del session_id
        with self._lock:
            self._last_recall_status = None
        if self._closed or self._client is None or is_trivial_prompt(query):
            return ""

        scrubbed_query = redact_for_egress(query, urls=True).strip()
        if not scrubbed_query:
            return ""

        slug_prefix = f"profiles/{self._profile_slug}/" if self._profile_slug else ""
        try:
            hits = self._client.search(
                scrubbed_query,
                limit=self._search_limit,
                timeout_s=self._prefetch_timeout_s,
                slug_prefix=slug_prefix,
            )
        except Exception as exc:
            logger.warning("xmuse-memory-gbrain prefetch degraded: %s", exc)
            return ""

        with self._lock:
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
        if self._closed or self._client is None:
            return
        # Allowlist only primary user-facing turns; skip subagent, flush, cron, etc.
        if self._agent_context != "primary":
            return

        scrubbed_user = redact_for_egress(user_content or "", urls=True).strip()
        scrubbed_assistant = redact_for_egress(assistant_content or "", urls=True).strip()
        if not scrubbed_user and not scrubbed_assistant:
            return

        sid = session_id or self._session_id or "default"
        try:
            self._client.put_turn_page(
                session_id=sid,
                user_content=scrubbed_user,
                assistant_content=scrubbed_assistant,
                platform=self._platform,
                profile_slug=self._profile_slug,
                timeout_s=self._write_timeout_s,
            )
        except Exception as exc:
            logger.warning("xmuse-memory-gbrain sync_turn failed for %s: %s", sid, exc)

    def shutdown(self) -> None:
        self._closed = True
        self._client = None


def register(ctx: Any) -> None:
    """Hermes plugin entrypoint: register a fresh MemoryProvider instance per load."""
    ctx.register_memory_provider(XMuseGBrainMemoryProvider())


__all__ = [
    "GBrainHit",
    "GBrainHttpClient",
    "PROVIDER_NAME",
    "XMuseGBrainMemoryProvider",
    "assert_builtin_memory_disabled",
    "format_recall_block",
    "load_yaml_mapping",
    "redact_for_egress",
    "register",
    "resolve_gbrain_token",
]
