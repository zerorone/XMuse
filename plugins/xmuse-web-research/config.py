"""Configuration, redaction, URL canonicalization, and safety gates for xmuse-web-research."""

from __future__ import annotations

import ipaddress
import math
import os
import re
import socket
import sys
import urllib.parse
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

PROMPT_VERSION = "web-research-v1"
ALLOWED_MODES = frozenset({"auto", "broad", "technical", "verify"})
EXECUTION_MODES = frozenset({"broad", "technical", "verify"})
EXCLUDED_PROVIDERS = frozenset({"xai", "openai-native"})

DEFAULT_MAX_RESULTS = 5
MIN_MAX_RESULTS = 1
MAX_RESULTS_CAP = 10

DEFAULT_MAX_EXTRACT_PAGES = 2
MIN_EXTRACT_PAGES = 0
MAX_EXTRACT_PAGES_CAP = 3

MAX_CONCURRENT_SEARCH_PROVIDERS = 3
DEFAULT_DECISION_TIMEOUT_S = 15.0
MIN_DECISION_TIMEOUT_S = 0.05
MAX_DECISION_TIMEOUT_S = 60.0

DEFAULT_SEARCH_TIMEOUT_S = 25.0
MIN_SEARCH_TIMEOUT_S = 0.05
MAX_SEARCH_TIMEOUT_S = 120.0

DEFAULT_EXTRACT_TIMEOUT_S = 60.0
MIN_EXTRACT_TIMEOUT_S = 0.05
MAX_EXTRACT_TIMEOUT_S = 180.0

MAX_CONTEXT_CHARS = 800
MAX_QUERY_CHARS = 400
MAX_SNIPPET_CHARS = 600
MAX_EXCERPT_CHARS = 3000
RRF_K = 60

DEFAULT_ROLE_PREFERENCES: dict[str, tuple[str, ...]] = {
    "broad_primary": ("tavily", "brave-free", "searxng", "ddgs"),
    "semantic_primary": ("exa", "perplexity", "parallel"),
    "independent_verify": ("keenable", "searxng", "brave-free", "parallel"),
    "extract_preferred": ("firecrawl", "exa", "tavily", "keenable"),
}

_TRACKING_PARAMS = frozenset({
    "fbclid", "gclid", "dclid", "msclkid", "yclid", "mc_cid", "mc_eid", "spm",
    "igshid", "si", "ved", "ei", "ref_src", "ref_url", "_hsenc", "_hsmi", "mkt_tok", "vero_id",
})
_SECRET_PARAMS = frozenset({
    "api_key", "api-key", "apikey", "access_token", "refresh_token", "id_token", "token",
    "secret", "password", "passwd", "client_secret", "sig", "signature", "auth", "key",
})
_PROXY_SCHEMES = ("ss", "ssr", "vmess", "vless", "trojan", "hysteria", "hysteria2", "tuic", "wireguard")
# 密钥前后常紧邻中文，只有 ASCII 词边界能识别这种输入。
_REDACT_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?a)\b(?:sk-(?:proj-|ant-)?|fc-|tvly-|pplx-)[A-Za-z0-9_-]{10,}"), "[REDACTED]"),
    (re.compile(r"(?a)\b(?:gh[pousr]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|AKIA[0-9A-Z]{16})\b"), "[REDACTED]"),
    (re.compile(r"(?i)(?a:\b)(Bearer\s+)[A-Za-z0-9._~+/=-]+"), r"\1[REDACTED]"),
    (
        re.compile(r"(?i)([?&](?:" + "|".join(_SECRET_PARAMS) + r")=)[^&#\s]+"),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(?i)\b(\w*(?:password|passwd|secret|api[-_]?key|token)[\"']?\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,;&]+)"),
        r"\1[REDACTED]",
    ),
    (re.compile(r"(?i)(https?://)[^/\s?#]+@"), r"\1[REDACTED]@"),
    (re.compile(r"(?i)(?a:\b)(?:socks[45]h?|" + "|".join(_PROXY_SCHEMES) + r")://[^\s<>\"']+"), "[REDACTED]"),
)

_BLOCKED_HOSTS = frozenset({"localhost", "metadata.google.internal", "metadata.goog"})
_DEFAULT_PORTS = {"http": 80, "https": 443}
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


@dataclass(frozen=True)
class DecisionModelConfig:
    enabled: bool = True
    provider: str | None = None
    model: str | None = None
    base_url: str | None = None
    api_key_env: str | None = None
    timeout_s: float = DEFAULT_DECISION_TIMEOUT_S


@dataclass(frozen=True)
class ResearchConfig:
    broad_primary: tuple[str, ...] = DEFAULT_ROLE_PREFERENCES["broad_primary"]
    semantic_primary: tuple[str, ...] = DEFAULT_ROLE_PREFERENCES["semantic_primary"]
    independent_verify: tuple[str, ...] = DEFAULT_ROLE_PREFERENCES["independent_verify"]
    extract_preferred: tuple[str, ...] = DEFAULT_ROLE_PREFERENCES["extract_preferred"]
    decision_model: DecisionModelConfig = DecisionModelConfig()
    search_timeout_s: float = DEFAULT_SEARCH_TIMEOUT_S
    extract_timeout_s: float = DEFAULT_EXTRACT_TIMEOUT_S


@dataclass(frozen=True)
class ProviderInfo:
    name: str
    display_name: str
    provider: Any
    keyed: bool

    @property
    def tier(self) -> str:
        return "keyed" if self.keyed else "keyless"


@dataclass(frozen=True)
class PlannedQuery:
    provider: str
    query: str


@dataclass(frozen=True)
class ResearchPlan:
    effective_mode: str
    queries: tuple[PlannedQuery, ...]
    extract_top_k: int
    source: str


def clamp_int(raw: Any, default: int, low: int, high: int) -> int:
    """Clamp integer-like value into [low, high], rejecting booleans and non-finite floats."""
    if isinstance(raw, bool) or (isinstance(raw, float) and not math.isfinite(raw)):
        return default
    try:
        val = int(raw)
    except (TypeError, ValueError, OverflowError):
        return default
    return max(low, min(high, val))


def clamp_timeout(raw: Any, default: float, low: float, high: float) -> float:
    """Clamp finite float timeout into [low, high]."""
    if raw is None or isinstance(raw, bool):
        return default
    try:
        val = float(raw)
    except (TypeError, ValueError, OverflowError):
        return default
    if not math.isfinite(val):
        return default
    return max(low, min(high, val))


def clean_text(text: Any, max_chars: int, *, extra_secrets: Iterable[str] = ()) -> str:
    """Redact before clipping so a secret spanning the limit cannot leak a prefix."""
    safe = redact_text(str(text or ""), extra_secrets=extra_secrets)
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+", " ", safe).strip()[:max_chars].rstrip()


def resolve_env_secret(env_name: str | None) -> str | None:
    """Resolve secret from Hermes scoped env or os.environ (never logged)."""
    if not env_name:
        return None
    try:
        from agent.web_search_provider import get_provider_env
    except ImportError:
        return os.environ.get(env_name, "").strip() or None
    try:
        return get_provider_env(env_name) or None
    except Exception:  # noqa: BLE001 - Hermes 拒绝访问时禁止回退到进程环境。
        return None


def redact_text(text: str, *, extra_secrets: Iterable[str] = ()) -> str:
    """Scrub API keys, tokens, credential params, proxy URIs, and explicit secrets."""
    if not text:
        return ""
    out = str(text)
    for secret in extra_secrets:
        if secret:
            out = out.replace(secret, "[REDACTED]")
            out = out.replace(urllib.parse.quote(secret, safe=""), "[REDACTED]")
    try:
        from agent.redact import redact_for_egress as hermes_redact
    except ImportError:
        hermes_redact = None
    vault_redact = getattr(sys.modules.get("xmuse_vault_cards"), "redact_vault_secrets", None)
    try:
        if hermes_redact:
            out = hermes_redact(out, urls=True)
        if vault_redact:
            out = vault_redact(out)
    except Exception:  # noqa: BLE001 - 脱敏失败禁止回传原文。
        return "[REDACTED]"
    for pattern, repl in _REDACT_RULES:
        out = pattern.sub(repl, out)
    return out


def redact_payload(value: Any, *, extra_secrets: Iterable[str] = ()) -> Any:
    """Recursively redact every string leaf in a JSON-compatible structure."""
    secrets = tuple(s for s in extra_secrets if s)
    if isinstance(value, str):
        return redact_text(value, extra_secrets=secrets)
    if isinstance(value, dict):
        return {redact_text(k, extra_secrets=secrets): redact_payload(v, extra_secrets=secrets)
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_payload(v, extra_secrets=secrets) for v in value]
    return value


def _strip_secret_params(value: str) -> str:
    path, _, query = value.partition("?")
    kept = [
        pair for pair in query.split("&")
        if urllib.parse.unquote_plus(pair.partition("=")[0]).strip().lower() not in _SECRET_PARAMS
    ]
    return path + ("?" + "&".join(kept) if any(kept) else "")


def sanitize_raw_url(raw_url: str, *, extra_secrets: Iterable[str] = ()) -> str:
    """Keep the provider's original link, including tracking, escaping and anchors."""
    original = re.sub(r"(?i)^(https?://)[^/?#]*@", r"\1", raw_url.strip())
    base, separator, fragment = original.partition("#")
    safe = _strip_secret_params(base) + separator + _strip_secret_params(fragment)
    return redact_text(safe, extra_secrets=extra_secrets)


def _normalize_spa_fragment(fragment: str) -> str:
    if not fragment.startswith(("/", "!")):
        return ""
    path, separator, query = _strip_secret_params(fragment).partition("?")
    path = re.sub(r"/{2,}", "/", path)
    if path not in ("/", "!/"):
        path = path.rstrip("/")
    return path + separator + query


def _normalize_query(query: str) -> str:
    pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
    kept = []
    for key, value in pairs:
        name = key.strip().lower()
        if name and not name.startswith("utm_") and name not in _TRACKING_PARAMS and name not in _SECRET_PARAMS:
            kept.append((key, value))
    return urllib.parse.urlencode(sorted(kept))


def normalize_url(raw_url: str) -> str:
    """Canonicalize an HTTP(S) URL for deduplication (keeps SPA hash routes, strips anchors/tracking/secrets)."""
    if not isinstance(raw_url, str):
        return ""
    try:
        parts = urllib.parse.urlsplit(raw_url.strip())
        port = parts.port
    except ValueError:
        return ""
    scheme = parts.scheme
    host = (parts.hostname or "").strip().lower().rstrip(".")
    if scheme not in _DEFAULT_PORTS or not host:
        return ""
    netloc = f"[{host}]" if ":" in host else host
    if port not in (None, _DEFAULT_PORTS[scheme]):
        netloc = f"{netloc}:{port}"
    path = re.sub(r"/{2,}", "/", parts.path).rstrip("/")
    spa_frag = _normalize_spa_fragment(parts.fragment)
    return urllib.parse.urlunsplit((scheme, netloc, path, _normalize_query(parts.query), spa_frag))


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
        or ip in _CGNAT_NET
    )


def _is_public_host(host: str, port: int) -> bool:
    if host in _BLOCKED_HOSTS or host.endswith((".local", ".internal")):
        return False
    try:
        return not _is_blocked_ip(ipaddress.ip_address(host))
    except ValueError:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        return bool(infos) and all(
            not _is_blocked_ip(ipaddress.ip_address(str(sa[0]).split("%")[0]))
            for _, _, _, _, sa in infos
        )


def default_url_safety_check(url: str) -> bool:
    """Delegate SSRF checks to Hermes `utils.url_safety.is_safe_url`, with fail-closed stdlib fallback."""
    try:
        from utils.url_safety import is_safe_url

        return bool(is_safe_url(url))
    except ImportError:
        pass
    except Exception:  # noqa: BLE001 - 原生安全检查异常时拒绝抽取。
        return False
    try:
        parts = urllib.parse.urlsplit((url or "").strip())
        host = (parts.hostname or "").strip().lower().rstrip(".")
        if parts.scheme not in _DEFAULT_PORTS or not host:
            return False
        return _is_public_host(host, parts.port or _DEFAULT_PORTS[parts.scheme])
    except (OSError, ValueError, UnicodeError, OverflowError):
        return False


def default_website_policy_check(url: str) -> dict[str, Any] | None:
    """Delegate website blocklist gate to Hermes `tools.website_policy.check_website_access`."""
    try:
        from tools.website_policy import check_website_access
    except ImportError:
        return None
    try:
        res = check_website_access(url)
        return dict(res) if isinstance(res, Mapping) else None
    except Exception:  # noqa: BLE001 - 策略检查失败禁止切源。
        return {"rule": "policy_error", "source": "website_policy"}


def _parse_role_tuple(raw: Any, default: tuple[str, ...]) -> tuple[str, ...]:
    if not isinstance(raw, (list, tuple)):
        return default
    names = list(
        dict.fromkeys(
            n for item in raw if (n := str(item or "").strip().lower()) and n not in EXCLUDED_PROVIDERS
        )
    )
    return tuple(names) if names else default


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def parse_research_config(raw: Mapping[str, Any] | None) -> ResearchConfig:
    raw = _mapping(raw)
    dm = _mapping(raw.get("decision_model"))
    en = dm.get("enabled", True)
    enabled = en if isinstance(en, bool) else str(en).strip().lower() in {"1", "true", "yes", "on"}

    def _opt_str(key: str) -> str | None:
        val = dm.get(key)
        return val.strip() or None if isinstance(val, str) else None

    return ResearchConfig(
        broad_primary=_parse_role_tuple(raw.get("broad_primary"), DEFAULT_ROLE_PREFERENCES["broad_primary"]),
        semantic_primary=_parse_role_tuple(raw.get("semantic_primary"), DEFAULT_ROLE_PREFERENCES["semantic_primary"]),
        independent_verify=_parse_role_tuple(
            raw.get("independent_verify"), DEFAULT_ROLE_PREFERENCES["independent_verify"]
        ),
        extract_preferred=_parse_role_tuple(
            raw.get("extract_preferred"), DEFAULT_ROLE_PREFERENCES["extract_preferred"]
        ),
        decision_model=DecisionModelConfig(
            enabled=enabled,
            provider=_opt_str("provider"),
            model=_opt_str("model"),
            base_url=_opt_str("base_url"),
            api_key_env=_opt_str("api_key_env"),
            timeout_s=clamp_timeout(
                dm.get("timeout_s"), DEFAULT_DECISION_TIMEOUT_S, MIN_DECISION_TIMEOUT_S, MAX_DECISION_TIMEOUT_S
            ),
        ),
        search_timeout_s=clamp_timeout(
            raw.get("search_timeout_s"), DEFAULT_SEARCH_TIMEOUT_S, MIN_SEARCH_TIMEOUT_S, MAX_SEARCH_TIMEOUT_S
        ),
        extract_timeout_s=clamp_timeout(
            raw.get("extract_timeout_s"), DEFAULT_EXTRACT_TIMEOUT_S, MIN_EXTRACT_TIMEOUT_S, MAX_EXTRACT_TIMEOUT_S
        ),
    )


def load_research_config() -> ResearchConfig:
    """Read optional `plugins.xmuse_web_research` config from Hermes config.yaml."""
    try:
        from hermes_cli.config import load_config_readonly

        cfg = _mapping(load_config_readonly())
    except (ImportError, OSError, ValueError):
        return ResearchConfig()
    plugins_cfg = _mapping(cfg.get("plugins"))
    if isinstance(plugins_cfg.get("xmuse_web_research"), Mapping):
        return parse_research_config(plugins_cfg["xmuse_web_research"])
    entries = _mapping(plugins_cfg.get("entries"))
    entry = _mapping(entries.get("xmuse-web-research"))
    settings = entry.get("settings")
    return parse_research_config(settings if isinstance(settings, Mapping) else entry.get("config"))
