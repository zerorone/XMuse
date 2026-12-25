"""XMuse Credential Card Vault Hermes plugin (LoginBackend + transform_tool_result + proxy tools)."""

from __future__ import annotations

import json
import logging
import os
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional

from .approvals import ApprovalBroker, VaultApprovalDeniedError
from .crypto import (
    VaultCipher,
    ensure_master_key,
    extract_origin,
    generate_totp_code,
    origin_handle_token,
)
from .redaction import REDACTED_VAULT_VALUE, redact_vault_secrets, register_vault_secret
from .store import CredentialCardMeta, VaultStore

logger = logging.getLogger(__name__)

BACKEND_NAME = "xmuse_vault"
BACKEND_PREFIX = f"{BACKEND_NAME}:"

try:
    from agent.vault_backends.base import LoginBackend as _HermesLoginBackend
    from agent.vault_store import VaultItemMeta
except ImportError:
    @dataclass(frozen=True)
    class VaultItemMeta:  # type: ignore[no-redef]
        id: str
        kind: str
        label: str
        origin: Optional[str]
        created_at: str
        identifier: Optional[str] = None
        identifier_type: Optional[str] = None
        has_otp: bool = False
        allowed_origins: tuple[str, ...] = ()

    class _HermesLoginBackend(ABC):  # type: ignore[no-redef]
        name: str
        display_name: str
        prefix: str
        needs_unlock: bool = False

        def owns(self, handle: str) -> bool:
            return handle.startswith(self.prefix)

        def is_unlocked(self) -> bool:
            return True

        def fill_context(self) -> AbstractContextManager:
            return nullcontext()

        @abstractmethod
        def list_items(self) -> list[VaultItemMeta]: ...

        @abstractmethod
        def get_meta(self, handle: str) -> Optional[VaultItemMeta]: ...

        @abstractmethod
        def resolve_password(self, handle: str) -> str: ...

        def resolve_otp(self, handle: str) -> Optional[str]:
            return None

        def resolve_secret(self, handle: str) -> dict[str, str]:
            return {"password": self.resolve_password(handle)}


def resolve_caller_token(explicit: str | None = None) -> str:
    if explicit is not None:
        return explicit.strip()
    env_val = os.environ.get("XMUSE_VAULT_CALLER_TOKEN", "").strip()
    if env_val:
        return env_val
    token_file = os.environ.get("XMUSE_VAULT_CALLER_TOKEN_FILE", "").strip()
    if token_file:
        try:
            return Path(token_file).read_text(encoding="utf-8").strip()
        except OSError:
            return ""
    return ""


def _resolve_proxy_url(explicit: str | None = None) -> str:
    base = explicit if explicit is not None else os.environ.get("XMUSE_TOKEN_PROXY_URL", "http://xmuse-token-proxy:8650")
    return base.rstrip("/")


def _detect_is_cron() -> bool:
    if os.environ.get("XMUSE_VAULT_IS_CRON", "").strip().lower() in ("1", "true", "yes"):
        return True
    if os.environ.get("HERMES_CRON_SESSION", "").strip().lower() in ("1", "true", "yes"):
        return True
    try:
        from gateway.session_context import get_session_env  # type: ignore[import-not-found]

        val = get_session_env("HERMES_CRON_SESSION", "")
        if str(val or "").strip().lower() in ("1", "true", "yes"):
            return True
    except Exception:
        pass
    return False


class _ProxyVaultClient:
    """Thin internal HTTP client talking to services/xmuse-token-proxy with caller-only token."""

    def __init__(self, proxy_url: str | None = None, caller_token: str | None = None) -> None:
        self._explicit_url = proxy_url
        self._explicit_token = caller_token

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        token = resolve_caller_token(self._explicit_token)
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def _request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        extra_headers: dict[str, str] | None = None,
        timeout_s: float = 160.0,
        allow_not_found: bool = False,
    ) -> dict[str, Any] | None:
        url = f"{_resolve_proxy_url(self._explicit_url)}{path}"
        data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
        headers = self._headers()
        if extra_headers:
            headers.update(extra_headers)
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            if allow_not_found and exc.code == 404:
                return None
            detail = exc.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(detail)
            except Exception:
                parsed = {"error": f"http_{exc.code}", "message": detail}
            if exc.code == 403 and parsed.get("error") == "vault_approval_denied":
                raise VaultApprovalDeniedError(
                    str(parsed.get("reason") or "denied"),
                    str(parsed.get("message") or "Vault access denied"),
                ) from exc
            raise RuntimeError(f"vault proxy HTTP {exc.code}: {parsed.get('message') or parsed.get('error')}") from exc

    def list_login_handles(self) -> list[dict[str, Any]]:
        data = self._request("GET", "/internal/vault/login-handles", timeout_s=10.0) or {}
        return list(data.get("items") or [])

    def get_login_handle_meta(self, handle_suffix: str) -> dict[str, Any] | None:
        data = self._request(
            "GET",
            f"/internal/vault/login-handles/{handle_suffix}",
            timeout_s=10.0,
            allow_not_found=True,
        )
        return None if data is None else data.get("item")

    def resolve_login_handle(
        self, handle_suffix: str, *, field: str, is_cron: bool, cell_id: str | None = None
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"handle_suffix": handle_suffix, "field": field, "is_cron": is_cron}
        if cell_id is not None:
            body["cell_id"] = cell_id
        return self._request(
            "POST",
            "/internal/vault/resolve",
            body=body,
            timeout_s=160.0,
        ) or {}

    def list_cards(self) -> list[dict[str, Any]]:
        data = self._request("GET", "/internal/vault/cards", timeout_s=10.0) or {}
        return list(data.get("cards") or [])

    def proxy_http_request(
        self,
        *,
        card_id: str,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        body: str | None = None,
        action: str = "http_request",
        is_cron: bool = False,
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            "/proxy/request",
            body={
                "card_id": card_id,
                "method": method,
                "url": url,
                "headers": headers or {},
                "body": body,
                "action": action,
                "is_cron": is_cron,
            },
            extra_headers={"X-XMuse-Card-Id": card_id},
            timeout_s=160.0,
        ) or {}


class XMuseVaultLoginBackend(_HermesLoginBackend):
    """Hermes PluginLoginBackend enforcing origin-bound opaque handles + 3-state approval.

    Attributes `name`, `prefix`, and `needs_unlock` are plain class attributes (no descriptors)
    to satisfy Hermes `agent.vault_backend_registry.static_name()`.
    """

    name: str = BACKEND_NAME
    display_name: str = "XMuse Vault"
    prefix: str = BACKEND_PREFIX
    needs_unlock: bool = False

    def __init__(
        self,
        *,
        broker: ApprovalBroker | None = None,
        proxy_client: _ProxyVaultClient | None = None,
        is_cron_fn: Callable[[], bool] | None = None,
    ) -> None:
        self._broker = broker
        self._proxy = proxy_client if proxy_client is not None else (_ProxyVaultClient() if broker is None else None)
        self._is_cron_fn = is_cron_fn or _detect_is_cron

    def _strip_prefix(self, handle: str) -> str:
        if not self.owns(handle):
            raise PermissionError(f"handle {handle!r} is outside {self.prefix} namespace")
        return handle[len(self.prefix) :]

    @staticmethod
    def _build_meta_from_card(card: CredentialCardMeta, origin_pattern: str) -> VaultItemMeta:
        exact_origin = extract_origin(origin_pattern)
        suffix = origin_handle_token(card.card_id, origin_pattern)
        # I2 zero-plaintext: never decrypt or expose account username in unapproved metadata.
        return VaultItemMeta(
            id=f"{BACKEND_PREFIX}{suffix}",
            kind="login",
            label=f"{card.name} ({exact_origin})",
            origin=exact_origin,
            created_at=card.created_at,
            identifier=None,
            identifier_type=None,
            has_otp=card.has_totp,
            allowed_origins=(exact_origin,),
        )

    def list_items(self) -> list[VaultItemMeta]:
        if self._broker is not None:
            items: list[VaultItemMeta] = []
            for card in self._broker.store.list_card_metas():
                if card.kind != "login":
                    continue
                for pat in card.origin_patterns:
                    items.append(self._build_meta_from_card(card, pat))
            return items

        assert self._proxy is not None
        raw_items = self._proxy.list_login_handles()
        return [
            VaultItemMeta(
                id=f"{BACKEND_PREFIX}{item['handle_suffix']}",
                kind="login",
                label=str(item["label"]),
                origin=str(item["origin"]),
                created_at=str(item["created_at"]),
                identifier=None,
                identifier_type=None,
                has_otp=bool(item.get("has_otp", False)),
                allowed_origins=(str(item["origin"]),),
            )
            for item in raw_items
        ]

    def get_meta(self, handle: str) -> Optional[VaultItemMeta]:
        if not self.owns(handle):
            return None
        suffix = self._strip_prefix(handle)
        if self._broker is not None:
            resolved = self._broker.store.resolve_origin_bound_handle(suffix)
            if resolved is None:
                return None
            card, origin_pat = resolved
            return self._build_meta_from_card(card, origin_pat)

        assert self._proxy is not None
        item = self._proxy.get_login_handle_meta(suffix)
        if not item:
            return None
        return VaultItemMeta(
            id=f"{BACKEND_PREFIX}{item['handle_suffix']}",
            kind="login",
            label=str(item["label"]),
            origin=str(item["origin"]),
            created_at=str(item["created_at"]),
            identifier=None,
            identifier_type=None,
            has_otp=bool(item.get("has_otp", False)),
            allowed_origins=(str(item["origin"]),),
        )

    def _resolve_field(self, handle: str, *, field: str, cell_id: str | None = None) -> str | None:
        suffix = self._strip_prefix(handle)
        is_cron = bool(self._is_cron_fn())

        if self._broker is not None:
            resolved = self._broker.store.resolve_origin_bound_handle(suffix)
            if resolved is None:
                raise VaultApprovalDeniedError("unknown_handle", "Unknown origin-bound vault handle.")
            card, origin_pat = resolved
            action = f"browser_fill_{field}"
            lease = self._broker.request_lease(
                card_id=card.card_id,
                target_url=origin_pat,
                action=action,
                is_cron=is_cron,
                cell_id=cell_id,
            )
            self._broker.consume_lease(
                lease.lease_id,
                card_id=card.card_id,
                origin=extract_origin(origin_pat),
                action=action,
            )
            secrets_map = self._broker.store.decrypt_secret_fields(card.card_id)
            if field == "username":
                value = secrets_map.get("username")
                if not value:
                    return None
                register_vault_secret(value)
                return value
            if field == "password":
                value = secrets_map.get("password")
                if not value:
                    raise VaultApprovalDeniedError("missing_secret", "Card has no password stored.")
                register_vault_secret(value)
                return value
            if field == "otp":
                seed = secrets_map.get("totp_secret")
                if not seed:
                    return None
                code = generate_totp_code(seed)
                register_vault_secret(seed)
                register_vault_secret(code)
                return code
            raise VaultApprovalDeniedError("unsupported_field", f"Unsupported field {field!r}")

        assert self._proxy is not None
        payload = self._proxy.resolve_login_handle(suffix, field=field, is_cron=is_cron, cell_id=cell_id)
        value = payload.get("value")
        if value is not None:
            register_vault_secret(str(value))
            return str(value)
        return None

    def resolve_username(self, handle: str, *, cell_id: str | None = None) -> Optional[str]:
        return self._resolve_field(handle, field="username", cell_id=cell_id)

    def resolve_password(self, handle: str, *, cell_id: str | None = None) -> str:
        value = self._resolve_field(handle, field="password", cell_id=cell_id)
        if not value:
            raise VaultApprovalDeniedError("missing_secret", "Unable to resolve password.")
        return value

    def resolve_otp(self, handle: str, *, cell_id: str | None = None) -> Optional[str]:
        return self._resolve_field(handle, field="otp", cell_id=cell_id)

    def resolve_secret(self, handle: str, *, cell_id: str | None = None) -> dict[str, str]:
        return {"password": self.resolve_password(handle, cell_id=cell_id)}


def transform_tool_result_hook(
    *,
    tool_name: str = "",
    args: dict[str, Any] | None = None,
    result: Any = None,
    **_: Any,
) -> Optional[str]:
    """Hermes `transform_tool_result` hook enforcing secondary vault secret redaction on ALL tools."""
    if not isinstance(result, str) or not result:
        return None
    scrubbed = redact_vault_secrets(result)
    try:
        from agent.redact import redact_for_egress as hermes_redact

        scrubbed = hermes_redact(scrubbed, urls=True)
    except Exception:
        pass
    return scrubbed if scrubbed != result else None


def _vault_list_cards_tool(args: dict[str, Any], *, proxy_client: _ProxyVaultClient) -> str:
    del args
    cards = proxy_client.list_cards()
    return json.dumps({"cards": cards, "count": len(cards)}, ensure_ascii=False)


def _vault_http_request_tool(args: dict[str, Any], *, proxy_client: _ProxyVaultClient) -> str:
    card_id = str(args.get("card_id") or "").strip()
    method = str(args.get("method") or "GET").strip().upper()
    url = str(args.get("url") or "").strip()
    headers = args.get("headers") if isinstance(args.get("headers"), dict) else {}
    body = args.get("body")
    action = str(args.get("action") or "http_request").strip() or "http_request"
    if not card_id or not url:
        return json.dumps(
            {"error": "invalid_arguments", "message": "card_id and url are required"},
            ensure_ascii=False,
        )
    try:
        resp = proxy_client.proxy_http_request(
            card_id=card_id,
            method=method,
            url=url,
            headers={str(k): str(v) for k, v in headers.items()},
            body=None if body is None else str(body),
            action=action,
            is_cron=_detect_is_cron(),
        )
        raw = json.dumps(resp, ensure_ascii=False)
        return redact_vault_secrets(raw)
    except VaultApprovalDeniedError as exc:
        return json.dumps(exc.to_dict(), ensure_ascii=False)
    except Exception as exc:
        return json.dumps(
            {"error": "vault_proxy_error", "message": redact_vault_secrets(str(exc))},
            ensure_ascii=False,
        )


def register(ctx: Any) -> None:
    """Hermes plugin entry point: register LoginBackend, transform_tool_result hook, and safe tools."""
    proxy = _ProxyVaultClient()
    backend = XMuseVaultLoginBackend(proxy_client=proxy)

    if hasattr(ctx, "register_login_backend"):
        ctx.register_login_backend(backend)
    if hasattr(ctx, "register_hook"):
        ctx.register_hook("transform_tool_result", transform_tool_result_hook)
    if hasattr(ctx, "register_tool"):
        ctx.register_tool(
            name="vault_list_cards",
            toolset="xmuse-vault",
            schema={
                "name": "vault_list_cards",
                "description": (
                    "List stored XMuse credential cards metadata only (card_id, name, kind, "
                    "origin_patterns). Never returns plaintext passwords or tokens."
                ),
                "parameters": {"type": "object", "properties": {}, "required": []},
            },
            handler=lambda args, **_: _vault_list_cards_tool(args, proxy_client=proxy),
        )
        ctx.register_tool(
            name="vault_http_request",
            toolset="xmuse-vault",
            schema={
                "name": "vault_http_request",
                "description": (
                    "Send an authenticated HTTP request using an api_token or oauth card via "
                    "xmuse-token-proxy after out-of-band 3-state owner approval. Plaintext "
                    "credentials never enter the model context."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "card_id": {"type": "string", "description": "Credential card ID"},
                        "method": {"type": "string", "description": "HTTP method (GET/POST/PUT/PATCH/DELETE)"},
                        "url": {"type": "string", "description": "Target URL matching card origin_patterns"},
                        "headers": {"type": "object", "description": "Optional non-auth request headers"},
                        "body": {"type": "string", "description": "Optional UTF-8 request body"},
                        "action": {"type": "string", "description": "Short action label shown on approval card"},
                    },
                    "required": ["card_id", "url"],
                },
            },
            handler=lambda args, **_: _vault_http_request_tool(args, proxy_client=proxy),
        )


__all__ = [
    "ApprovalBroker",
    "BACKEND_NAME",
    "BACKEND_PREFIX",
    "REDACTED_VAULT_VALUE",
    "VaultApprovalDeniedError",
    "VaultCipher",
    "VaultStore",
    "XMuseVaultLoginBackend",
    "ensure_master_key",
    "redact_vault_secrets",
    "register",
    "register_vault_secret",
    "transform_tool_result_hook",
]
