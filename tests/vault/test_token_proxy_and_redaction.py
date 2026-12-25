"""End-to-end integration tests for xmuse-token-proxy, Web /api/vault/* proxy, SSRF/redirect guards, and Compose wiring."""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
PROXY_SERVER_PATH = REPO_ROOT / "services" / "xmuse-token-proxy" / "server.py"
WEB_SERVER_PATH = REPO_ROOT / "web" / "server.py"


def _load_module(name: str, path: Path) -> Any:
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


proxy_mod = _load_module("xmuse_token_proxy_server_test", PROXY_SERVER_PATH)
web_mod = _load_module("xmuse_web_server_test", WEB_SERVER_PATH)


def _dyn_secret(tag: str) -> str:
    return "+".join(["xmuse", tag, "0" * 16]) + "/="


def _http_json(
    url: str,
    *,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    token: str | None = None,
    extra_headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, Any]]:
    headers = {"Accept": "application/json"}
    if extra_headers:
        headers.update(extra_headers)
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        return exc.code, json.loads(raw) if raw else {}


def _start_echo_upstream():
    received: list[dict[str, Any]] = []

    class EchoHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            req_body = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""
            auth = self.headers.get("Authorization", "")
            received.append({"path": self.path, "auth": auth, "body": req_body})

            if self.path.startswith("/api/redirect"):
                self.send_response(302)
                self.send_header("Location", "https://evil.example/steal")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            # Deliberately echo raw, URL-encoded, and Base64 token forms + Set-Cookie to test redaction.
            tok_only = auth.replace("Bearer ", "")
            echo = json.dumps(
                {
                    "echo_raw": tok_only,
                    "echo_url": urllib.parse.quote(tok_only, safe=""),
                    "echo_b64": base64.b64encode(tok_only.encode("utf-8")).decode("ascii"),
                    "req_body": req_body,
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Echo-Auth", auth)
            self.send_header("Set-Cookie", "sid=sensitive-cookie; HttpOnly")
            self.send_header("Content-Length", str(len(echo)))
            self.end_headers()
            self.wfile.write(echo)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), EchoHandler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv, received


def _start_proxy_and_web(tmp_path: Path, *, allow_private_targets: bool):
    mods = proxy_mod._load_vault_modules()
    key = mods["crypto"].ensure_master_key(tmp_path / "vault-master.key", auto_create=True)
    cipher = mods["crypto"].VaultCipher(key)
    repo = mods["store"].SqliteVaultRepository(tmp_path / "vault.db")
    store = mods["store"].VaultStore(repo, cipher)
    store.migrate()
    broker = mods["approvals"].ApprovalBroker(store, approval_timeout_s=5.0, lease_ttl_s=60.0)

    caller_token = _dyn_secret("caller")
    admin_token = _dyn_secret("admin")
    app = proxy_mod.TokenProxyApp(
        store=store,
        broker=broker,
        caller_token=caller_token,
        admin_token=admin_token,
        allow_private_targets=allow_private_targets,
    )
    proxy_srv = ThreadingHTTPServer(("127.0.0.1", 0), proxy_mod.make_handler(app))
    threading.Thread(target=proxy_srv.serve_forever, daemon=True).start()
    proxy_url = f"http://127.0.0.1:{proxy_srv.server_port}"

    web_srv = web_mod.create_server(
        host="127.0.0.1",
        port=0,
        hermes_url="http://127.0.0.1:1",
        gbrain_url="http://127.0.0.1:1",
        token_proxy_url=proxy_url,
        vault_admin_token=admin_token,
    )
    threading.Thread(target=web_srv.serve_forever, daemon=True).start()
    web_url = f"http://127.0.0.1:{web_srv.server_port}"

    return proxy_srv, web_srv, repo, proxy_url, web_url, caller_token, admin_token


def test_token_separation_web_crud_three_state_proxy_redaction_and_no_redirect(tmp_path: Path) -> None:
    echo_srv, received = _start_echo_upstream()
    proxy_srv, web_srv, repo, proxy_url, web_url, caller_token, admin_token = _start_proxy_and_web(
        tmp_path, allow_private_targets=True
    )
    try:
        origin = f"http://127.0.0.1:{echo_srv.server_port}"
        api_token = _dyn_secret("apitok")

        # 1. Token separation: unauthenticated -> 401; caller_token on /admin/* -> 403.
        st_noauth, _ = _http_json(f"{proxy_url}/admin/cards")
        assert st_noauth == 401
        st_caller_admin, err_caller = _http_json(f"{proxy_url}/admin/cards", token=caller_token)
        assert st_caller_admin == 403
        assert err_caller["error"] == "admin_token_required"

        # 2. Web /api/vault/cards creates card via admin_token and NEVER returns plaintext.
        st_create, created = _http_json(
            f"{web_url}/api/vault/cards",
            method="POST",
            body={
                "name": "Echo Service API",
                "kind": "api_token",
                "origin_patterns": [f"{origin}/api"],
                "token_key": api_token,
                "header_template": "Authorization: Bearer {token}",
            },
        )
        assert st_create == 201
        card_id = created["card"]["card_id"]
        assert api_token not in json.dumps(created)

        # Path traversal attempt via Web /api/vault/.. must not reach /internal/*.
        st_trav, _ = _http_json(f"{web_url}/api/vault/../internal/vault/cards")
        assert st_trav in (404, 405)

        # 3. Caller issues /proxy/request -> waits for Web 3-state approval (`once`).
        result_box: dict[str, Any] = {}

        def _run_proxy_call() -> None:
            st, data = _http_json(
                f"{proxy_url}/proxy/request",
                method="POST",
                token=caller_token,
                body={
                    "card_id": card_id,
                    "method": "POST",
                    "url": f"{origin}/api/v1/echo",
                    "headers": {"Authorization": "Bearer forged-should-be-overwritten"},
                    "body": "hello-vault",
                    "action": "call_echo",
                },
            )
            result_box["status"] = st
            result_box["data"] = data

        req_thread = threading.Thread(target=_run_proxy_call, daemon=True)
        req_thread.start()

        # Poll Web console /api/vault/approvals/pending and approve `once`.
        approved_id = None
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            st_p, pending_payload = _http_json(f"{web_url}/api/vault/approvals/pending")
            assert st_p == 200
            if pending_payload["approvals"]:
                apr = pending_payload["approvals"][0]
                assert [b["label"] for b in apr["buttons"]] == [
                    "授权（本次）",
                    "一次点击永久授权",
                    "拒绝",
                ]
                approved_id = apr["approval_id"]
                st_d, decided = _http_json(
                    f"{web_url}/api/vault/approvals/{approved_id}/decide",
                    method="POST",
                    body={"decision": "once"},
                )
                assert st_d == 200
                assert decided["state"] == "APPROVED_ONCE"
                break
            time.sleep(0.02)

        assert approved_id is not None
        req_thread.join(timeout=3.0)
        assert result_box["status"] == 200
        resp = result_box["data"]

        # Upstream received the REAL injected token (forged header overwritten).
        assert len(received) == 1
        assert received[0]["auth"] == f"Bearer {api_token}"

        # Response body and headers have ZERO plaintext/URL-encoded/Base64 token leaks and no Set-Cookie.
        dumped = json.dumps(resp)
        url_enc_token = urllib.parse.quote(api_token, safe="")
        assert url_enc_token != api_token
        assert api_token not in dumped
        assert url_enc_token not in dumped
        assert base64.b64encode(api_token.encode("utf-8")).decode("ascii") not in dumped
        assert "«redacted-vault-secret»" in resp["body"]
        assert "Set-Cookie" not in resp["headers"]

        # 4. Origin mismatch fails closed immediately with 403.
        st_mis, mis_data = _http_json(
            f"{proxy_url}/proxy/request",
            method="POST",
            token=caller_token,
            body={
                "card_id": card_id,
                "method": "POST",
                "url": f"{origin}/other/path",
                "action": "call_echo",
            },
        )
        assert st_mis == 403
        assert mis_data["reason"] == "origin_mismatch"

        # 5. Permanent approval via X-XMuse-Card-Id header -> subsequent Cron call + 302 redirect check.
        perm_result_box: dict[str, Any] = {}

        def _run_perm_proxy_call() -> None:
            st, data = _http_json(
                f"{proxy_url}/proxy/request",
                method="POST",
                token=caller_token,
                extra_headers={"X-XMuse-Card-Id": card_id},
                body={
                    "method": "POST",
                    "url": f"{origin}/api/v1/echo",
                    "body": "hello-perm",
                    "action": "call_echo",
                },
            )
            perm_result_box["status"] = st
            perm_result_box["data"] = data

        t_perm = threading.Thread(target=_run_perm_proxy_call, daemon=True)
        t_perm.start()
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            _, pending_payload = _http_json(f"{web_url}/api/vault/approvals/pending")
            if pending_payload["approvals"]:
                aid = pending_payload["approvals"][0]["approval_id"]
                _http_json(
                    f"{web_url}/api/vault/approvals/{aid}/decide",
                    method="POST",
                    body={"decision": "permanent"},
                )
                break
            time.sleep(0.02)
        t_perm.join(timeout=3.0)
        assert not t_perm.is_alive()
        assert perm_result_box["status"] == 200
        assert len(received) == 2

        # HTTP-backed LoginBackend.get_meta returns None cleanly on 404 (deleted/unknown handle).
        vault_pkg = sys.modules["xmuse_vault_cards"]
        proxy_client = vault_pkg._ProxyVaultClient(proxy_url=proxy_url, caller_token=caller_token)
        http_backend = vault_pkg.XMuseVaultLoginBackend(proxy_client=proxy_client)
        assert http_backend.get_meta("xmuse_vault:card_missing__deadbeef") is None

        # PATCH card via Web API updates metadata without requiring re-sending token_key.
        st_patch, patched = _http_json(
            f"{web_url}/api/vault/cards/{card_id}",
            method="PATCH",
            body={"name": "Echo Service API v2"},
        )
        assert st_patch == 200
        assert patched["card"]["name"] == "Echo Service API v2"
        assert api_token not in json.dumps(patched)

        # Cron call hitting /api/redirect auto-passes permanent grant and returns 302 without following to evil.example.
        st_redir, redir_data = _http_json(
            f"{proxy_url}/proxy/request",
            method="POST",
            token=caller_token,
            body={
                "card_id": card_id,
                "method": "POST",
                "url": f"{origin}/api/redirect",
                "action": "call_echo",
                "is_cron": True,
            },
        )
        assert st_redir == 200
        assert redir_data["status"] == 302
        assert redir_data["headers"].get("Location") == "https://evil.example/steal"

        # 6. Revoking permanent grant via Web API immediately blocks next Cron call.
        st_g, grants_data = _http_json(f"{web_url}/api/vault/grants")
        assert st_g == 200 and len(grants_data["grants"]) == 1
        gid = grants_data["grants"][0]["grant_id"]
        st_rev, rev_data = _http_json(f"{web_url}/api/vault/grants/{gid}/revoke", method="POST", body={})
        assert st_rev == 200 and rev_data["revoked"] is True

        st_after_rev, after_data = _http_json(
            f"{proxy_url}/proxy/request",
            method="POST",
            token=caller_token,
            body={
                "card_id": card_id,
                "method": "POST",
                "url": f"{origin}/api/v1/echo",
                "action": "call_echo",
                "is_cron": True,
            },
        )
        assert st_after_rev == 403
        assert after_data["reason"] == "cron_denied"
    finally:
        proxy_srv.shutdown()
        proxy_srv.server_close()
        web_srv.shutdown()
        web_srv.server_close()
        echo_srv.shutdown()
        echo_srv.server_close()
        repo.close()


def test_ssrf_private_target_blocked_by_default(tmp_path: Path) -> None:
    proxy_srv, web_srv, repo, proxy_url, web_url, caller_token, _ = _start_proxy_and_web(
        tmp_path, allow_private_targets=False
    )
    try:
        st_c, created = _http_json(
            f"{web_url}/api/vault/cards",
            method="POST",
            body={
                "name": "Loopback Attempt",
                "kind": "api_token",
                "origin_patterns": ["http://127.0.0.1:9999"],
                "token_key": _dyn_secret("ssrf"),
            },
        )
        assert st_c == 201
        st_req, data = _http_json(
            f"{proxy_url}/proxy/request",
            method="POST",
            token=caller_token,
            body={
                "card_id": created["card"]["card_id"],
                "method": "GET",
                "url": "http://127.0.0.1:9999/secret",
                "is_cron": True,
            },
        )
        assert st_req == 403
        assert data["error"] == "ssrf_blocked"
    finally:
        proxy_srv.shutdown()
        proxy_srv.server_close()
        web_srv.shutdown()
        web_srv.server_close()
        repo.close()


def test_compose_isolation_and_entrypoint_vault_upgrade(tmp_path: Path) -> None:
    from ruamel.yaml import YAML

    yaml = YAML(typ="safe")
    compose = yaml.load((REPO_ROOT / "deploy" / "docker-compose.yml").read_text(encoding="utf-8"))
    services = compose["services"]

    # xmuse-token-proxy: zero host ports, sole holder of vault-key and XMUSE_VAULT_DATABASE_URL.
    tp = services["xmuse-token-proxy"]
    assert "ports" not in tp
    assert any("vault-key:/run/secrets/xmuse-vault-key" in v for v in tp["volumes"])
    assert "XMUSE_VAULT_DATABASE_URL" in tp["environment"]

    # xmuse-core: no vault-key, no vault-admin-token, no direct XMUSE_DATABASE_URL.
    core = services["xmuse-core"]
    assert "XMUSE_DATABASE_URL" not in core["environment"]
    assert not any("vault-key" in v or "vault-admin-token" in v for v in core["volumes"])
    assert any("vault-caller-token:/opt/xmuse/vault-caller-token:ro" in v for v in core["volumes"])

    # xmuse-web: no vault-key, no vault-caller-token, only read-only vault-admin-token.
    web_svc = services["xmuse-web"]
    assert not any("vault-key" in v or "vault-caller-token" in v for v in web_svc["volumes"])
    assert any("vault-admin-token:/opt/xmuse/vault-admin-token:ro" in v for v in web_svc["volumes"])

    # Entrypoint idempotently upgrades both missing vault block and empty vault.xmuse_vault: {}.
    hermes_home = tmp_path / "hermes-home"
    hermes_home.mkdir()
    legacy_cfg = hermes_home / "config.yaml"
    legacy_cfg.write_text(
        "memory:\n  memory_enabled: false\n  user_profile_enabled: false\n  nudge_interval: 0\n  provider: xmuse-memory-gbrain\nvault:\n  xmuse_vault: {}\n",
        encoding="utf-8",
    )
    env = os.environ.copy()
    env.update(
        {
            "HERMES_HOME": str(hermes_home),
            "XMUSE_CONFIG_TEMPLATE": str(REPO_ROOT / "config" / "hermes" / "config.yaml.tmpl"),
            "API_SERVER_KEY_FILE": str(tmp_path / "api_server.key"),
            "HERMES_PYTHON": sys.executable,
            "XMUSE_MEMORY_PLUGIN_DIR": str(REPO_ROOT / "plugins" / "xmuse-memory-gbrain"),
        }
    )
    proc = subprocess.run(
        ["sh", str(REPO_ROOT / "docker" / "hermes-core" / "entrypoint.sh"), "true"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    upgraded = yaml.load(legacy_cfg.read_text(encoding="utf-8"))
    assert upgraded["vault"]["xmuse_vault"]["enabled"] is True


def test_oauth_access_token_endpoint_enforces_approval_kind_origin_and_never_leaks_secrets(
    tmp_path: Path,
) -> None:
    received_forms: list[dict[str, list[str]]] = []
    minted_token = _dyn_secret("oatok")
    client_secret = _dyn_secret("clsec")
    refresh_token = _dyn_secret("reftok")

    class OAuthMockHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""
            received_forms.append(urllib.parse.parse_qs(raw))
            resp = json.dumps(
                {
                    "access_token": minted_token,
                    "token_type": "Bearer",
                    "expires_in": 3599,
                    "scope": "https://mail.google.com/",
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

    oauth_srv = ThreadingHTTPServer(("127.0.0.1", 0), OAuthMockHandler)
    threading.Thread(target=oauth_srv.serve_forever, daemon=True).start()
    proxy_srv, web_srv, repo, proxy_url, web_url, caller_token, admin_token = _start_proxy_and_web(
        tmp_path, allow_private_targets=True
    )
    try:
        token_url = f"http://127.0.0.1:{oauth_srv.server_port}/token"
        oauth_json = json.dumps(
            {
                "client_id": "xmuse-gmail-client.apps.googleusercontent.com",
                "client_secret": client_secret,
                "refresh_token": refresh_token,
                "token_uri": token_url,
                "email_address": "owner@example.com",
            }
        )
        st_c, created = _http_json(
            f"{web_url}/api/vault/cards",
            method="POST",
            body={
                "name": "Gmail OAuth",
                "kind": "oauth",
                "origin_patterns": [token_url],
                "token_key": oauth_json,
            },
        )
        assert st_c == 201
        card_id = created["card"]["card_id"]

        # Unauthenticated request -> 401.
        st_unauth, _ = _http_json(
            f"{proxy_url}/internal/vault/oauth/access-token",
            method="POST",
            body={"card_id": card_id, "action": "gmail_imap_connect", "target_url": token_url},
        )
        assert st_unauth == 401

        # Cron without permanent grant -> Fail-Closed 403.
        st_cron, cron_err = _http_json(
            f"{proxy_url}/internal/vault/oauth/access-token",
            method="POST",
            token=caller_token,
            body={
                "card_id": card_id,
                "action": "gmail_imap_connect",
                "target_url": token_url,
                "is_cron": True,
            },
        )
        assert st_cron == 403
        assert cron_err["reason"] == "cron_denied"
        assert len(received_forms) == 0

        # Origin mismatch -> 403 without hitting token endpoint.
        st_orig, orig_err = _http_json(
            f"{proxy_url}/internal/vault/oauth/access-token",
            method="POST",
            token=caller_token,
            body={
                "card_id": card_id,
                "action": "gmail_imap_connect",
                "target_url": "https://evil.example/token",
            },
        )
        assert st_orig == 403
        assert orig_err["reason"] == "origin_mismatch"

        # Non-oauth card -> 403 invalid_card_kind.
        st_api, api_card = _http_json(
            f"{web_url}/api/vault/cards",
            method="POST",
            body={
                "name": "Not OAuth",
                "kind": "api_token",
                "origin_patterns": [token_url],
                "token_key": _dyn_secret("notoauth"),
            },
        )
        assert st_api == 201
        st_kind, kind_err = _http_json(
            f"{proxy_url}/internal/vault/oauth/access-token",
            method="POST",
            token=caller_token,
            body={
                "card_id": api_card["card"]["card_id"],
                "action": "gmail_imap_connect",
                "target_url": token_url,
            },
        )
        assert st_kind == 403
        assert kind_err["reason"] == "invalid_card_kind"

        # Approve permanently -> mints access_token; client_secret/refresh_token NEVER returned.
        result_box: dict[str, Any] = {}

        def _call_mint() -> None:
            st, body = _http_json(
                f"{proxy_url}/internal/vault/oauth/access-token",
                method="POST",
                token=caller_token,
                body={
                    "card_id": card_id,
                    "action": "gmail_imap_connect",
                    "target_url": token_url,
                },
            )
            result_box["status"] = st
            result_box["body"] = body

        th = threading.Thread(target=_call_mint, daemon=True)
        th.start()
        deadline = time.monotonic() + 3.0
        approval_id = None
        while time.monotonic() < deadline:
            st_p, pending = _http_json(f"{web_url}/api/vault/approvals/pending")
            if st_p == 200 and pending.get("approvals"):
                approval_id = pending["approvals"][0]["approval_id"]
                break
            time.sleep(0.05)
        assert approval_id is not None

        st_d, _ = _http_json(
            f"{web_url}/api/vault/approvals/{approval_id}/decide",
            method="POST",
            body={"decision": "permanent"},
        )
        assert st_d == 200
        th.join(timeout=5.0)
        assert result_box["status"] == 200
        body = result_box["body"]
        assert body["access_token"] == minted_token
        assert body["token_type"] == "Bearer"
        assert body["expires_in"] == 3599
        assert body["email_address"] == "owner@example.com"
        assert body["scope"] == "https://mail.google.com/"
        serialized = json.dumps(body)
        assert client_secret not in serialized
        assert refresh_token not in serialized
        assert "client_secret" not in body
        assert "refresh_token" not in body
        assert len(received_forms) == 1
        assert received_forms[0]["grant_type"] == ["refresh_token"]

        # Subsequent call with permanent grant auto-passes even with is_cron=True.
        st_auto, auto_body = _http_json(
            f"{proxy_url}/internal/vault/oauth/access-token",
            method="POST",
            token=caller_token,
            body={
                "card_id": card_id,
                "action": "gmail_imap_connect",
                "target_url": token_url,
                "is_cron": True,
            },
        )
        assert st_auto == 200
        assert auto_body["access_token"] == minted_token

        # Invalid egress_proxy_url scheme -> 400 bad_request.
        st_bad_proxy, bad_proxy_err = _http_json(
            f"{proxy_url}/internal/vault/oauth/access-token",
            method="POST",
            token=caller_token,
            body={
                "card_id": card_id,
                "action": "gmail_imap_connect",
                "target_url": token_url,
                "egress_proxy_url": "socks5://127.0.0.1:18001",
            },
        )
        assert st_bad_proxy == 400
        assert bad_proxy_err["error"] == "bad_request"
    finally:
        oauth_srv.shutdown()
        oauth_srv.server_close()
        proxy_srv.shutdown()
        proxy_srv.server_close()
        web_srv.shutdown()
        web_srv.server_close()
        repo.close()
