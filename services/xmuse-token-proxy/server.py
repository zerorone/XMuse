"""XMuse Token Proxy & Credential Vault Service (single-writer master key + 3-state approval broker).

Security boundaries:
- Only this service mounts `~/.xmuse/vault-key` (`vault-master.key`, 0600 fail-closed) and connects
  to PostgreSQL Vault tables (`XMUSE_VAULT_DATABASE_URL`).
- Exposes ZERO host ports (internal Docker network only).
- Strict token separation:
  - `XMUSE_VAULT_CALLER_TOKEN` (`xmuse-core`): metadata listing, login handle resolve, `/proxy/request`.
    Attempting any `/admin/*` route with caller token returns HTTP 403.
  - `XMUSE_VAULT_ADMIN_TOKEN` (`xmuse-web`): card CRUD, pending approvals, 3-state decide,
    permanent grant revocation, and audit log (never returns plaintext passwords/tokens).
- `/proxy/request` enforces exact Origin binding, SSRF private-IP block, no automatic redirect
  following (prevents cross-origin credential leakage), optional Concord egress proxy, and
  producer-side response redaction (plain, URL-encoded, and Base64 echoes).
"""

from __future__ import annotations

import hmac
import importlib.util
import json
import logging
import os
import secrets
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

logger = logging.getLogger("xmuse.token_proxy")

REPO_ROOT = Path(__file__).resolve().parents[2]
_ALLOWED_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_STRIPPED_RESPONSE_HEADERS = frozenset({"set-cookie", "authorization", "proxy-authorization"})
_MAX_REQUEST_BODY_BYTES = 1 * 1024 * 1024
_MAX_UPSTREAM_BODY_BYTES = 256 * 1024


def _load_vault_modules() -> dict[str, Any]:
    """Load plugins/xmuse-vault-cards as a proper package without relying on hyphenated imports."""
    pkg_name = "xmuse_vault_cards"
    if pkg_name not in sys.modules:
        candidates = [
            REPO_ROOT / "plugins" / "xmuse-vault-cards",
            Path("/opt/hermes/plugins/xmuse-vault-cards"),
            Path("/opt/xmuse/plugins/xmuse-vault-cards"),
        ]
        plugin_dir = next((p for p in candidates if (p / "__init__.py").is_file()), None)
        if plugin_dir is None:
            raise RuntimeError("unable to locate plugins/xmuse-vault-cards")
        spec = importlib.util.spec_from_file_location(
            pkg_name,
            plugin_dir / "__init__.py",
            submodule_search_locations=[str(plugin_dir)],
        )
        if spec is None or spec.loader is None:
            raise RuntimeError(f"failed to load plugin spec from {plugin_dir}")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[pkg_name] = mod
        spec.loader.exec_module(mod)
    return {
        "pkg": sys.modules[pkg_name],
        "crypto": sys.modules[f"{pkg_name}.crypto"],
        "fsm": sys.modules[f"{pkg_name}.fsm"],
        "redaction": sys.modules[f"{pkg_name}.redaction"],
        "store": sys.modules[f"{pkg_name}.store"],
        "approvals": sys.modules[f"{pkg_name}.approvals"],
    }


def ensure_service_token(env_var: str, file_env_var: str, default_path: Path) -> str:
    """Resolve an internal auth token from env or atomically mint a 0600 token file."""
    direct = os.environ.get(env_var, "").strip()
    if direct:
        return direct
    path_raw = os.environ.get(file_env_var, "").strip()
    token_path = Path(path_raw) if path_raw else default_path
    if token_path.exists():
        val = token_path.read_text(encoding="utf-8").strip()
        if val:
            return val
    token_path.parent.mkdir(parents=True, exist_ok=True)
    minted = secrets.token_urlsafe(32)
    tmp_path = token_path.with_suffix(".tmp")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(minted + "\n")
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, token_path)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
    return minted


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Never auto-follow HTTP redirects so injected auth headers can never leak cross-origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def _check_ssrf_target(url: str, *, allow_private_targets: bool, crypto_mod: Any) -> None:
    if allow_private_targets:
        return
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").strip()
    if not host or crypto_mod.is_private_or_loopback_host(host):
        raise PermissionError(f"target host {host!r} is blocked by SSRF private-network guard")
    try:
        infos = socket.getaddrinfo(host, parts.port or (443 if parts.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except OSError as exc:
        raise RuntimeError(f"DNS lookup failed for {host!r}: {exc}") from exc
    for info in infos:
        ip_str = info[4][0]
        if crypto_mod.is_private_or_loopback_host(ip_str):
            raise PermissionError(f"resolved target IP {ip_str!r} for {host!r} is private/loopback")


def _sanitize_outgoing_headers(raw_headers: dict[str, Any] | None, injected_name: str) -> dict[str, str]:
    cleaned: dict[str, str] = {}
    injected_lower = injected_name.lower()
    for k, v in (raw_headers or {}).items():
        name = str(k).strip()
        val = str(v)
        if not name or "\r" in name or "\n" in name or "\r" in val or "\n" in val:
            raise ValueError("invalid CR/LF or empty HTTP header")
        lower = name.lower()
        # Never allow caller to override the injected credential header or hop-by-hop headers.
        if lower in (injected_lower, "host", "content-length", "connection", "proxy-authorization"):
            continue
        cleaned[name] = val
    return cleaned


def _format_injected_header(template: str | None, token: str) -> tuple[str, str]:
    tpl = (template or "Authorization: Bearer {token}").strip()
    if ":" not in tpl or "{token}" not in tpl:
        raise ValueError("card header_template is invalid")
    name, val_tpl = tpl.split(":", 1)
    header_name = name.strip()
    header_val = val_tpl.strip().replace("{token}", token)
    if "\r" in header_name or "\n" in header_name or "\r" in header_val or "\n" in header_val:
        raise ValueError("formatted credential header contains illegal CR/LF")
    return header_name, header_val


class TokenProxyApp:
    """In-process application container powering ThreadingHTTPServer (and unit tests)."""

    def __init__(
        self,
        *,
        store: Any,
        broker: Any,
        caller_token: str,
        admin_token: str,
        allow_private_targets: bool = False,
        upstream_proxy_url: str | None = None,
        upstream_timeout_s: float = 30.0,
    ) -> None:
        self.mods = _load_vault_modules()
        self.store = store
        self.broker = broker
        self.caller_token = caller_token
        self.admin_token = admin_token
        self.allow_private_targets = allow_private_targets
        self.upstream_proxy_url = (upstream_proxy_url or "").strip()
        self.upstream_timeout_s = max(1.0, float(upstream_timeout_s))

    def authorize(self, auth_header: str | None, *, require_admin: bool) -> bool:
        if not auth_header or not auth_header.startswith("Bearer "):
            return False
        presented = auth_header[7:].strip()
        if not presented:
            return False
        is_admin = bool(self.admin_token) and hmac.compare_digest(presented, self.admin_token)
        if require_admin:
            return is_admin
        is_caller = bool(self.caller_token) and hmac.compare_digest(presented, self.caller_token)
        return is_admin or is_caller

    def list_login_handles(self) -> list[dict[str, Any]]:
        crypto_mod = self.mods["crypto"]
        items: list[dict[str, Any]] = []
        for card in self.store.list_card_metas():
            if card.kind != "login":
                continue
            for pat in card.origin_patterns:
                exact_origin = crypto_mod.extract_origin(pat)
                items.append(
                    {
                        "handle_suffix": crypto_mod.origin_handle_token(card.card_id, pat),
                        "card_id": card.card_id,
                        "label": f"{card.name} ({exact_origin})",
                        "origin": exact_origin,
                        "created_at": card.created_at,
                        "identifier": None,
                        "has_otp": card.has_totp,
                    }
                )
        return items

    def get_login_handle(self, handle_suffix: str) -> dict[str, Any] | None:
        crypto_mod = self.mods["crypto"]
        resolved = self.store.resolve_origin_bound_handle(handle_suffix)
        if resolved is None:
            return None
        card, origin_pat = resolved
        exact_origin = crypto_mod.extract_origin(origin_pat)
        return {
            "handle_suffix": handle_suffix,
            "card_id": card.card_id,
            "label": f"{card.name} ({exact_origin})",
            "origin": exact_origin,
            "created_at": card.created_at,
            "identifier": None,
            "has_otp": card.has_totp,
        }

    def resolve_login_handle(self, *, handle_suffix: str, field: str, is_cron: bool, cell_id: str | None = None) -> dict[str, Any]:
        crypto_mod = self.mods["crypto"]
        approvals_mod = self.mods["approvals"]
        if field not in ("username", "password", "otp"):
            raise approvals_mod.VaultApprovalDeniedError("unsupported_field", f"Field {field!r} cannot be resolved.")
        resolved = self.store.resolve_origin_bound_handle(handle_suffix)
        if resolved is None:
            raise approvals_mod.VaultApprovalDeniedError("unknown_handle", "Unknown origin-bound login handle.")
        card, origin_pat = resolved
        action = f"browser_fill_{field}"
        lease = self.broker.request_lease(
            card_id=card.card_id,
            target_url=origin_pat,
            action=action,
            is_cron=is_cron,
            cell_id=cell_id,
        )
        self.broker.consume_lease(
            lease.lease_id,
            card_id=card.card_id,
            origin=crypto_mod.extract_origin(origin_pat),
            action=action,
        )
        secrets_map = self.store.decrypt_secret_fields(card.card_id)
        if field == "username":
            val = secrets_map.get("username")
            if not val:
                return {"value": None, "field": "username"}
            return {"value": val, "field": "username"}
        if field == "password":
            val = secrets_map.get("password")
            if not val:
                raise approvals_mod.VaultApprovalDeniedError("missing_secret", "Login card has no password.")
            return {"value": val, "field": "password"}
        seed = secrets_map.get("totp_secret")
        if not seed:
            return {"value": None, "field": "otp"}
        return {"value": crypto_mod.generate_totp_code(seed), "field": "otp"}

    def execute_proxy_request(self, payload: dict[str, Any]) -> dict[str, Any]:
        crypto_mod = self.mods["crypto"]
        approvals_mod = self.mods["approvals"]
        redaction_mod = self.mods["redaction"]

        card_id = str(payload.get("card_id") or "").strip()
        method = str(payload.get("method") or "GET").strip().upper()
        target_url = str(payload.get("url") or "").strip()
        action = str(payload.get("action") or "http_request").strip() or "http_request"
        is_cron = bool(payload.get("is_cron", False))
        cell_id = payload.get("cell_id")
        body = payload.get("body")
        raw_headers = payload.get("headers") if isinstance(payload.get("headers"), dict) else {}

        if method not in _ALLOWED_HTTP_METHODS:
            raise ValueError(f"unsupported HTTP method: {method!r}")
        if not card_id or not target_url:
            raise ValueError("card_id and url are required")

        card = self.store.get_card_meta(card_id)
        if card is None:
            raise approvals_mod.VaultApprovalDeniedError("card_not_found", f"Card {card_id!r} not found.")
        if card.kind not in ("api_token", "oauth"):
            raise approvals_mod.VaultApprovalDeniedError(
                "invalid_card_kind",
                f"Card {card.name!r} has kind {card.kind!r}; /proxy/request only accepts api_token or oauth cards.",
                card_id=card_id,
            )

        origin = crypto_mod.extract_origin(target_url)
        if not crypto_mod.url_matches_any_pattern(target_url, card.origin_patterns):
            self.store.record_audit(
                card_id=card_id,
                origin=origin,
                action=action,
                cell_id=cell_id,
                decision="deny",
                outcome="origin_mismatch",
            )
            raise approvals_mod.VaultApprovalDeniedError(
                "origin_mismatch",
                f"Target URL {target_url!r} does not match allowed origins for card {card.name!r}.",
                card_id=card_id,
                origin=origin,
            )

        _check_ssrf_target(target_url, allow_private_targets=self.allow_private_targets, crypto_mod=crypto_mod)

        # Enforce 3-state approval and atomic single-use lease consumption.
        lease = self.broker.request_lease(
            card_id=card_id,
            target_url=target_url,
            action=action,
            is_cron=is_cron,
            cell_id=cell_id,
        )
        self.broker.consume_lease(
            lease.lease_id,
            card_id=card_id,
            origin=origin,
            action=action,
        )

        # Decrypt secret ONLY inside this local request scope and bind a dedicated per-request redactor.
        secret_fields = self.store.decrypt_secret_fields(card_id)
        token_val = secret_fields.get("token_key")
        if not token_val:
            raise approvals_mod.VaultApprovalDeniedError("missing_secret", "Card has no stored token_key.")

        local_redactor = redaction_mod.VaultRedactor()
        local_redactor.register(token_val)

        header_name, header_val = _format_injected_header(card.header_template, token_val)
        outgoing_headers = _sanitize_outgoing_headers(raw_headers, header_name)
        outgoing_headers[header_name] = header_val

        req_data = body.encode("utf-8") if isinstance(body, str) else None
        req = urllib.request.Request(target_url, data=req_data, headers=outgoing_headers, method=method)

        handlers: list[Any] = [_NoRedirectHandler()]
        if self.upstream_proxy_url:
            handlers.append(
                urllib.request.ProxyHandler(
                    {"http": self.upstream_proxy_url, "https": self.upstream_proxy_url}
                )
            )
        else:
            # Explicit empty ProxyHandler ignores inherited container env proxies unless configured.
            handlers.append(urllib.request.ProxyHandler({}))
        opener = urllib.request.build_opener(*handlers)

        try:
            with opener.open(req, timeout=self.upstream_timeout_s) as resp:
                status_code = int(resp.status)
                raw_resp_headers = list(resp.headers.items())
                raw_resp_bytes = resp.read(_MAX_UPSTREAM_BODY_BYTES + 1)
        except urllib.error.HTTPError as exc:
            status_code = int(exc.code)
            raw_resp_headers = list(exc.headers.items()) if exc.headers else []
            raw_resp_bytes = exc.read(_MAX_UPSTREAM_BODY_BYTES + 1)
        finally:
            token_val = ""
            header_val = ""
            outgoing_headers.clear()
            secret_fields.clear()

        truncated = len(raw_resp_bytes) > _MAX_UPSTREAM_BODY_BYTES
        body_text = raw_resp_bytes[:_MAX_UPSTREAM_BODY_BYTES].decode("utf-8", errors="replace")
        safe_body = local_redactor.redact(body_text)
        safe_headers: dict[str, str] = {}
        for k, v in raw_resp_headers:
            if k.lower() in _STRIPPED_RESPONSE_HEADERS:
                continue
            safe_headers[k] = local_redactor.redact(v)
        local_redactor.clear()

        return {
            "status": status_code,
            "headers": safe_headers,
            "body": safe_body,
            "truncated": truncated,
            "redacted": True,
        }

    def mint_oauth_access_token(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Mint a short-lived OAuth2 access_token strictly in-process after 3-state approval.

        client_secret and refresh_token are decrypted only within this scope, never returned,
        and redacted from any upstream error messages.
        """
        crypto_mod = self.mods["crypto"]
        approvals_mod = self.mods["approvals"]
        redaction_mod = self.mods["redaction"]

        card_id = str(payload.get("card_id") or "").strip()
        action = str(payload.get("action") or "oauth_token_refresh").strip() or "oauth_token_refresh"
        explicit_target_url = str(payload.get("target_url") or "").strip()
        target_url = explicit_target_url or "https://oauth2.googleapis.com/token"
        is_cron = bool(payload.get("is_cron", False))
        cell_id = payload.get("cell_id")
        egress_proxy_url = str(payload.get("egress_proxy_url") or "").strip()

        if not card_id:
            raise ValueError("card_id is required")
        if egress_proxy_url:
            if "\r" in egress_proxy_url or "\n" in egress_proxy_url:
                raise ValueError("invalid egress_proxy_url")
            parsed_proxy = urllib.parse.urlsplit(egress_proxy_url)
            if parsed_proxy.scheme not in ("http", "https") or not parsed_proxy.hostname:
                raise ValueError("egress_proxy_url must be a valid http(s) URL")

        card = self.store.get_card_meta(card_id)
        if card is None:
            raise approvals_mod.VaultApprovalDeniedError("card_not_found", f"Card {card_id!r} not found.")
        if card.kind != "oauth":
            raise approvals_mod.VaultApprovalDeniedError(
                "invalid_card_kind",
                f"Card {card.name!r} has kind {card.kind!r}; /internal/vault/oauth/access-token requires kind='oauth'.",
                card_id=card_id,
            )

        origin = crypto_mod.extract_origin(target_url)
        if not crypto_mod.url_matches_any_pattern(target_url, card.origin_patterns):
            self.store.record_audit(
                card_id=card_id,
                origin=origin,
                action=action,
                cell_id=cell_id,
                decision="deny",
                outcome="origin_mismatch",
            )
            raise approvals_mod.VaultApprovalDeniedError(
                "origin_mismatch",
                f"Target URL {target_url!r} does not match allowed origins for OAuth card {card.name!r}.",
                card_id=card_id,
                origin=origin,
            )

        _check_ssrf_target(target_url, allow_private_targets=self.allow_private_targets, crypto_mod=crypto_mod)

        lease = self.broker.request_lease(
            card_id=card_id,
            target_url=target_url,
            action=action,
            is_cron=is_cron,
            cell_id=cell_id,
        )
        self.broker.consume_lease(
            lease.lease_id,
            card_id=card_id,
            origin=origin,
            action=action,
        )

        secret_fields = self.store.decrypt_secret_fields(card_id)
        raw_token_key = secret_fields.get("token_key") or ""
        oauth_cfg: dict[str, Any] = {}
        client_id = ""
        client_secret = ""
        refresh_token = ""
        email_address = ""
        form_bytes = b""
        local_redactor = redaction_mod.VaultRedactor()
        try:
            try:
                parsed = json.loads(raw_token_key)
            except Exception as exc:
                raise ValueError("OAuth card token_key must be a valid JSON object") from exc
            if not isinstance(parsed, dict):
                raise ValueError("OAuth card token_key must be a JSON object")
            oauth_cfg = parsed

            client_id = str(oauth_cfg.get("client_id") or "").strip()
            client_secret = str(oauth_cfg.get("client_secret") or "").strip()
            refresh_token = str(oauth_cfg.get("refresh_token") or "").strip()
            email_address = str(oauth_cfg.get("email_address") or "").strip()
            card_token_uri = str(oauth_cfg.get("token_uri") or "").strip()
            if not client_id or not client_secret or not refresh_token:
                raise ValueError("OAuth card JSON requires non-empty client_id, client_secret, and refresh_token")

            local_redactor.register(client_secret)
            local_redactor.register(refresh_token)

            effective_url = target_url
            if not explicit_target_url and card_token_uri and card_token_uri != target_url:
                if not crypto_mod.url_matches_any_pattern(card_token_uri, card.origin_patterns):
                    raise approvals_mod.VaultApprovalDeniedError(
                        "origin_mismatch",
                        "Card token_uri does not match allowed origins.",
                        card_id=card_id,
                        origin=crypto_mod.extract_origin(card_token_uri),
                    )
                _check_ssrf_target(
                    card_token_uri,
                    allow_private_targets=self.allow_private_targets,
                    crypto_mod=crypto_mod,
                )
                effective_url = card_token_uri

            form_bytes = urllib.parse.urlencode(
                {
                    "grant_type": "refresh_token",
                    "client_id": client_id,
                    "client_secret": client_secret,
                    "refresh_token": refresh_token,
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                effective_url,
                data=form_bytes,
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
                method="POST",
            )
            effective_proxy = egress_proxy_url or self.upstream_proxy_url
            handlers: list[Any] = [_NoRedirectHandler()]
            if effective_proxy:
                # Set proxy directly on Request so explicit egress_proxy_url is honored even when
                # macOS/system no_proxy or loopback bypass rules would otherwise skip ProxyHandler.
                parsed_eff = urllib.parse.urlsplit(effective_proxy)
                proxy_host_port = parsed_eff.netloc
                req.set_proxy(proxy_host_port, parsed_eff.scheme)
                handlers.append(urllib.request.ProxyHandler({}))
            else:
                handlers.append(urllib.request.ProxyHandler({}))
            opener = urllib.request.build_opener(*handlers)

            try:
                with opener.open(req, timeout=self.upstream_timeout_s) as resp:
                    status_code = int(resp.status)
                    raw_resp = resp.read(_MAX_UPSTREAM_BODY_BYTES)
            except urllib.error.HTTPError as exc:
                err_body = exc.read(_MAX_UPSTREAM_BODY_BYTES).decode("utf-8", errors="replace")
                safe_err = local_redactor.redact(err_body[:512])
                raise RuntimeError(f"OAuth2 token endpoint returned HTTP {exc.code}: {safe_err}") from exc
            except urllib.error.URLError as exc:
                safe_err = local_redactor.redact(str(exc.reason)[:512])
                raise RuntimeError(f"OAuth2 token endpoint unreachable: {safe_err}") from exc

            if status_code < 200 or status_code >= 300:
                safe_err = local_redactor.redact(raw_resp.decode("utf-8", errors="replace")[:512])
                raise RuntimeError(f"OAuth2 token endpoint returned HTTP {status_code}: {safe_err}")

            try:
                token_data = json.loads(raw_resp.decode("utf-8", errors="replace"))
            except Exception as exc:
                raise RuntimeError("OAuth2 token endpoint returned non-JSON response") from exc
            if not isinstance(token_data, dict):
                raise RuntimeError("OAuth2 token endpoint returned invalid JSON payload")

            access_token = str(token_data.get("access_token") or "").strip()
            if not access_token:
                raise RuntimeError("OAuth2 token endpoint response missing access_token")
            token_type = str(token_data.get("token_type") or "Bearer").strip() or "Bearer"
            try:
                expires_in = int(token_data.get("expires_in", 3600))
            except (TypeError, ValueError):
                expires_in = 3600
            scope = str(token_data.get("scope") or "").strip()

            result: dict[str, Any] = {
                "access_token": access_token,
                "token_type": token_type,
                "expires_in": expires_in,
                "email_address": email_address,
            }
            if scope:
                result["scope"] = scope
            return result
        finally:
            raw_token_key = ""
            client_secret = ""
            refresh_token = ""
            form_bytes = b""
            oauth_cfg.clear()
            secret_fields.clear()
            local_redactor.clear()


def make_handler(app: TokenProxyApp) -> type[BaseHTTPRequestHandler]:
    approvals_mod = app.mods["approvals"]
    crypto_mod = app.mods["crypto"]
    fsm_mod = app.mods["fsm"]
    store_mod = app.mods["store"]

    class VaultProxyHTTPHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            logger.info("%s - %s", self.address_string(), format % args)

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any]:
            length_raw = self.headers.get("Content-Length", "0")
            try:
                length = int(length_raw)
            except ValueError as exc:
                raise ValueError("invalid Content-Length") from exc
            if length < 0 or length > _MAX_REQUEST_BODY_BYTES:
                raise ValueError("request body too large")
            if length == 0:
                return {}
            raw = self.rfile.read(length)
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("JSON body must be an object")
            return parsed

        def _require_auth(self, *, require_admin: bool) -> bool:
            if app.authorize(self.headers.get("Authorization"), require_admin=require_admin):
                return True
            if require_admin and app.authorize(self.headers.get("Authorization"), require_admin=False):
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "admin_token_required", "message": "Admin token is required for /admin/* endpoints."},
                )
                return False
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"error": "unauthorized", "message": "Missing or invalid Bearer token."},
            )
            return False

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            if path == "/health":
                self._send_json(
                    HTTPStatus.OK,
                    {"status": "ok", "cards_count": len(app.store.list_card_metas())},
                )
                return

            if path == "/internal/vault/cards":
                if not self._require_auth(require_admin=False):
                    return
                cards = [c.to_dict() for c in app.store.list_card_metas()]
                self._send_json(HTTPStatus.OK, {"cards": cards})
                return

            if path == "/internal/vault/login-handles":
                if not self._require_auth(require_admin=False):
                    return
                self._send_json(HTTPStatus.OK, {"items": app.list_login_handles()})
                return

            if path.startswith("/internal/vault/login-handles/"):
                if not self._require_auth(require_admin=False):
                    return
                suffix = urllib.parse.unquote(path[len("/internal/vault/login-handles/") :])
                item = app.get_login_handle(suffix)
                if item is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
                    return
                self._send_json(HTTPStatus.OK, {"item": item})
                return

            if path == "/admin/cards":
                if not self._require_auth(require_admin=True):
                    return
                cards = [c.to_dict() for c in app.store.list_card_metas()]
                self._send_json(HTTPStatus.OK, {"cards": cards})
                return

            if path == "/admin/approvals/pending":
                if not self._require_auth(require_admin=True):
                    return
                self._send_json(HTTPStatus.OK, {"approvals": app.broker.list_pending()})
                return

            if path == "/admin/grants":
                if not self._require_auth(require_admin=True):
                    return
                include_revoked = (qs.get("include_revoked") or ["0"])[0] in ("1", "true", "yes")
                grants = [g.to_dict() for g in app.store.list_grants(include_revoked=include_revoked)]
                self._send_json(HTTPStatus.OK, {"grants": grants})
                return

            if path == "/admin/audit":
                if not self._require_auth(require_admin=True):
                    return
                limit = int((qs.get("limit") or ["100"])[0])
                audits = [a.to_dict() for a in app.store.list_audits(limit=limit)]
                self._send_json(HTTPStatus.OK, {"audits": audits})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

        def do_POST(self) -> None:
            path = urllib.parse.urlsplit(self.path).path

            if path == "/internal/vault/resolve":
                if not self._require_auth(require_admin=False):
                    return
                try:
                    body = self._read_json()
                    res = app.resolve_login_handle(
                        handle_suffix=str(body.get("handle_suffix") or ""),
                        field=str(body.get("field") or "password"),
                        is_cron=bool(body.get("is_cron", False)),
                        cell_id=body.get("cell_id"),
                    )
                    self._send_json(HTTPStatus.OK, res)
                except approvals_mod.VaultApprovalDeniedError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, exc.to_dict())
                except (ValueError, crypto_mod.OriginValidationError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "bad_request", "message": str(exc)})
                return

            if path == "/internal/vault/oauth/access-token":
                if not self._require_auth(require_admin=False):
                    return
                try:
                    body = self._read_json()
                    res = app.mint_oauth_access_token(body)
                    self._send_json(HTTPStatus.OK, res)
                except approvals_mod.VaultApprovalDeniedError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, exc.to_dict())
                except PermissionError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "ssrf_blocked", "message": str(exc)})
                except (ValueError, crypto_mod.OriginValidationError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "bad_request", "message": str(exc)})
                except Exception as exc:
                    self._send_json(HTTPStatus.BAD_GATEWAY, {"error": "upstream_error", "message": str(exc)})
                return

            if path == "/proxy/request":
                if not self._require_auth(require_admin=False):
                    return
                try:
                    body = self._read_json()
                    header_card_id = (self.headers.get("X-XMuse-Card-Id") or "").strip()
                    body_card_id = str(body.get("card_id") or "").strip()
                    if header_card_id:
                        if body_card_id and body_card_id != header_card_id:
                            raise ValueError("X-XMuse-Card-Id header conflicts with body card_id")
                        body["card_id"] = header_card_id
                    res = app.execute_proxy_request(body)
                    self._send_json(HTTPStatus.OK, res)
                except approvals_mod.VaultApprovalDeniedError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, exc.to_dict())
                except PermissionError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "ssrf_blocked", "message": str(exc)})
                except (ValueError, crypto_mod.OriginValidationError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "bad_request", "message": str(exc)})
                except Exception as exc:
                    self._send_json(HTTPStatus.BAD_GATEWAY, {"error": "upstream_error", "message": str(exc)})
                return

            if path == "/admin/cards":
                if not self._require_auth(require_admin=True):
                    return
                try:
                    body = self._read_json()
                    meta = app.store.create_card(
                        name=str(body.get("name") or ""),
                        kind=str(body.get("kind") or ""),
                        origin_patterns=body.get("origin_patterns") or [],
                        username=body.get("username"),
                        password=body.get("password"),
                        token_key=body.get("token_key"),
                        totp_secret=body.get("totp_secret"),
                        header_template=body.get("header_template"),
                    )
                    self._send_json(HTTPStatus.CREATED, {"card": meta.to_dict()})
                except (store_mod.VaultStoreError, crypto_mod.OriginValidationError, ValueError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_card", "message": str(exc)})
                return

            if path.startswith("/admin/approvals/") and path.endswith("/decide"):
                if not self._require_auth(require_admin=True):
                    return
                approval_id = urllib.parse.unquote(path[len("/admin/approvals/") : -len("/decide")])
                try:
                    body = self._read_json()
                    decision = str(body.get("decision") or "")
                    actor = str(body.get("actor") or "owner")
                    result = app.broker.decide(approval_id, decision, actor=actor)
                    self._send_json(HTTPStatus.OK, result)
                except KeyError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found", "message": str(exc)})
                except (fsm_mod.InvalidVaultTransitionError, ValueError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_decision", "message": str(exc)})
                return

            if path.startswith("/admin/grants/") and path.endswith("/revoke"):
                if not self._require_auth(require_admin=True):
                    return
                grant_id = urllib.parse.unquote(path[len("/admin/grants/") : -len("/revoke")])
                revoked = app.store.revoke_grant(grant_id)
                if not revoked:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found", "message": "Grant not found or already revoked."})
                    return
                self._send_json(HTTPStatus.OK, {"grant_id": grant_id, "revoked": True})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

        def do_PATCH(self) -> None:
            path = urllib.parse.urlsplit(self.path).path
            if path.startswith("/admin/cards/"):
                if not self._require_auth(require_admin=True):
                    return
                card_id = urllib.parse.unquote(path[len("/admin/cards/") :])
                try:
                    body = self._read_json()
                    meta = app.store.update_card(
                        card_id,
                        name=body.get("name"),
                        origin_patterns=body.get("origin_patterns"),
                        username=body.get("username"),
                        password=body.get("password"),
                        token_key=body.get("token_key"),
                        totp_secret=body.get("totp_secret"),
                        header_template=body.get("header_template"),
                    )
                    if meta is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
                        return
                    self._send_json(HTTPStatus.OK, {"card": meta.to_dict()})
                except (store_mod.VaultStoreError, crypto_mod.OriginValidationError, ValueError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_card", "message": str(exc)})
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

        def do_DELETE(self) -> None:
            path = urllib.parse.urlsplit(self.path).path
            if path.startswith("/admin/cards/"):
                if not self._require_auth(require_admin=True):
                    return
                card_id = urllib.parse.unquote(path[len("/admin/cards/") :])
                if not app.store.delete_card(card_id):
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
                    return
                self._send_json(HTTPStatus.OK, {"card_id": card_id, "deleted": True})
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    return VaultProxyHTTPHandler


def build_app_from_env() -> TokenProxyApp:
    mods = _load_vault_modules()
    crypto_mod = mods["crypto"]
    store_mod = mods["store"]
    approvals_mod = mods["approvals"]

    key_path = Path(os.environ.get("XMUSE_VAULT_MASTER_KEY_FILE", "/run/secrets/xmuse-vault-key/vault-master.key"))
    auto_create = os.environ.get("XMUSE_VAULT_AUTO_CREATE_KEY", "1").strip().lower() in ("1", "true", "yes")
    raw_key = crypto_mod.ensure_master_key(key_path, auto_create=auto_create)
    cipher = crypto_mod.VaultCipher(raw_key)

    dsn = os.environ.get("XMUSE_VAULT_DATABASE_URL", "").strip()
    if dsn.startswith("sqlite://"):
        repo = store_mod.SqliteVaultRepository(dsn[len("sqlite://") :] or ":memory:")
    elif dsn:
        repo = store_mod.PostgresVaultRepository(dsn)
    else:
        raise RuntimeError("XMUSE_VAULT_DATABASE_URL is required (PostgreSQL DSN or sqlite:// path)")

    store = store_mod.VaultStore(repo, cipher)
    store.migrate()

    timeout_s = float(os.environ.get("XMUSE_VAULT_APPROVAL_TIMEOUT_S", "120"))
    lease_ttl_s = float(os.environ.get("XMUSE_VAULT_LEASE_TTL_S", "60"))
    alert_webhook_url = os.environ.get("XMUSE_VAULT_ALERT_WEBHOOK_URL", "").strip()

    def _emit_alert(event_type: str, payload: dict[str, Any]) -> None:
        # Never log or transmit plaintext secrets; payload only contains card_id/name/origin/action.
        if event_type == "cron_denied":
            logger.warning(
                "[vault-alert] cron_denied card=%s origin=%s action=%s",
                payload.get("card_name") or payload.get("card_id"),
                payload.get("origin"),
                payload.get("action"),
            )
        else:
            logger.info(
                "[vault-alert] pending_approval id=%s card=%s origin=%s action=%s",
                payload.get("approval_id"),
                payload.get("card_name") or payload.get("card_id"),
                payload.get("origin"),
                payload.get("action"),
            )
        if alert_webhook_url:
            req = urllib.request.Request(
                alert_webhook_url,
                data=json.dumps({"event": event_type, "data": payload}, ensure_ascii=False).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5.0):
                pass

    broker = approvals_mod.ApprovalBroker(
        store,
        approval_timeout_s=timeout_s,
        lease_ttl_s=lease_ttl_s,
        on_pending=lambda info: _emit_alert("pending_approval", info),
        on_cron_denied=lambda info: _emit_alert("cron_denied", info),
    )

    caller_token = ensure_service_token(
        "XMUSE_VAULT_CALLER_TOKEN",
        "XMUSE_VAULT_CALLER_TOKEN_FILE",
        Path("/run/xmuse-vault-tokens/caller.token"),
    )
    admin_token = ensure_service_token(
        "XMUSE_VAULT_ADMIN_TOKEN",
        "XMUSE_VAULT_ADMIN_TOKEN_FILE",
        Path("/run/xmuse-vault-tokens/admin.token"),
    )
    proxy_url = os.environ.get("XMUSE_CONCORD_PROXY_URL", "").strip()
    return TokenProxyApp(
        store=store,
        broker=broker,
        caller_token=caller_token,
        admin_token=admin_token,
        allow_private_targets=False,
        upstream_proxy_url=proxy_url or None,
    )


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    host = os.environ.get("XMUSE_TOKEN_PROXY_HOST", "0.0.0.0")
    port = int(os.environ.get("XMUSE_TOKEN_PROXY_PORT", "8650"))
    app = build_app_from_env()
    server = ThreadingHTTPServer((host, port), make_handler(app))
    logger.info("xmuse-token-proxy listening on %s:%s (zero host ports)", host, port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
