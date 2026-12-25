"""End-to-end integration & wiring tests for Ticket 05 Gmail OAuth + Vault Token Proxy."""

from __future__ import annotations

import importlib.util
import json
import logging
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
from ruamel.yaml import YAML

REPO_ROOT = Path(__file__).resolve().parents[2]
CONFIG_TMPL = REPO_ROOT / "config" / "hermes" / "config.yaml.tmpl"
COMPOSE_FILE = REPO_ROOT / "deploy" / "docker-compose.yml"
ENV_EXAMPLE = REPO_ROOT / "deploy" / ".env.example"

EXPECTED_EMAIL_ENV_VARS = (
    "EMAIL_AUTH_MODE",
    "EMAIL_ADDRESS",
    "EMAIL_VAULT_CARD_ID",
    "EMAIL_ALLOWED_USERS",
    "EMAIL_HOME_ADDRESS",
    "EMAIL_IMAP_HOST",
    "EMAIL_SMTP_HOST",
    "EMAIL_AUTHSERV_ID",
    "EMAIL_USE_IDLE",
    "EMAIL_EGRESS_SLOT",
    "EMAIL_PROXY_URL",
)


def _dyn_secret(tag: str) -> str:
    return "+".join(["xmuse", tag, "0" * 16])


def _load_module(name: str, file_path: Path) -> Any:
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, file_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _http_json(
    url: str,
    *,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    token: str | None = None,
) -> tuple[int, dict[str, Any], dict[str, str]]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), json.loads(resp.read().decode("utf-8")), hdrs
    except urllib.error.HTTPError as exc:
        hdrs = {k.lower(): v for k, v in exc.headers.items()}
        raw = exc.read().decode("utf-8", errors="replace")
        return int(exc.code), (json.loads(raw) if raw.startswith("{") else {"raw": raw}), hdrs


def _start_token_proxy(tmp_path: Path) -> tuple[ThreadingHTTPServer, Any, str, str, str]:
    proxy_mod = _load_module(
        "xmuse_token_proxy_server_gmail_test",
        REPO_ROOT / "services" / "xmuse-token-proxy" / "server.py",
    )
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
        allow_private_targets=True,
    )
    srv = ThreadingHTTPServer(("127.0.0.1", 0), proxy_mod.make_handler(app))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, repo, f"http://127.0.0.1:{srv.server_port}", caller_token, admin_token


def _wait_and_decide(
    proxy_url: str,
    admin_token: str,
    decision: str,
) -> str:
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        st, pending, _ = _http_json(f"{proxy_url}/admin/approvals/pending", token=admin_token)
        if st == 200 and pending.get("approvals"):
            approval_id = pending["approvals"][0]["approval_id"]
            st_d, _, _ = _http_json(
                f"{proxy_url}/admin/approvals/{approval_id}/decide",
                method="POST",
                token=admin_token,
                body={"decision": decision},
            )
            assert st_d == 200
            return approval_id
        time.sleep(0.03)
    raise AssertionError("timed out waiting for pending approval")


def test_gmail_oauth_token_minting_3state_approval_redaction_and_egress_proxy(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    client_secret = _dyn_secret("gmail_clsec")
    refresh_token = _dyn_secret("gmail_reftok")
    minted_1 = _dyn_secret("gmail_at1")
    minted_2 = _dyn_secret("gmail_at2")
    mint_counter = {"n": 0}
    oauth_forms: list[dict[str, list[str]]] = []
    proxy_hits: list[str] = []
    fail_mode = {"active": False}

    class MockOAuthServer(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""
            oauth_forms.append(urllib.parse.parse_qs(raw))
            if fail_mode["active"]:
                # Echo secrets in upstream error to verify producer-side redaction.
                err = json.dumps(
                    {
                        "error": "invalid_grant",
                        "error_description": f"bad {client_secret} and {refresh_token}",
                    }
                ).encode("utf-8")
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(err)))
                self.end_headers()
                self.wfile.write(err)
                return

            mint_counter["n"] += 1
            tok = minted_1 if mint_counter["n"] == 1 else minted_2
            body = json.dumps(
                {
                    "access_token": tok,
                    "token_type": "Bearer",
                    "expires_in": 3600,
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class MockHTTPForwardProxy(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            proxy_hits.append(self.path)
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length else b""
            fwd_req = urllib.request.Request(
                self.path,
                data=raw,
                headers={"Content-Type": self.headers.get("Content-Type", "application/x-www-form-urlencoded")},
                method="POST",
            )
            with urllib.request.urlopen(fwd_req, timeout=5) as resp:
                data = resp.read()
                self.send_response(resp.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

    oauth_srv = ThreadingHTTPServer(("127.0.0.1", 0), MockOAuthServer)
    egress_srv = ThreadingHTTPServer(("127.0.0.1", 0), MockHTTPForwardProxy)
    threading.Thread(target=oauth_srv.serve_forever, daemon=True).start()
    threading.Thread(target=egress_srv.serve_forever, daemon=True).start()
    proxy_srv, repo, proxy_url, caller_token, admin_token = _start_token_proxy(tmp_path)

    caplog.set_level(logging.DEBUG)
    try:
        token_url = f"http://127.0.0.1:{oauth_srv.server_port}/token"
        egress_url = f"http://127.0.0.1:{egress_srv.server_port}"

        st_c, created, _ = _http_json(
            f"{proxy_url}/admin/cards",
            method="POST",
            token=admin_token,
            body={
                "name": "Gmail OAuth",
                "kind": "oauth",
                "origin_patterns": [token_url],
                "token_key": json.dumps(
                    {
                        "client_id": "xmuse-gmail-e2e.apps.googleusercontent.com",
                        "client_secret": client_secret,
                        "refresh_token": refresh_token,
                        "token_uri": token_url,
                        "email_address": "alice@gmail.com",
                    }
                ),
            },
        )
        assert st_c == 201
        card_id = created["card"]["card_id"]

        # 1. Cron without permanent grant -> Fail-Closed 403.
        st_cron, cron_body, _ = _http_json(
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
        assert cron_body["reason"] == "cron_denied"

        # 2. Interactive request denied -> Fail-Closed 403.
        deny_box: dict[str, Any] = {}

        def _req_deny() -> None:
            st, body, _ = _http_json(
                f"{proxy_url}/internal/vault/oauth/access-token",
                method="POST",
                token=caller_token,
                body={"card_id": card_id, "action": "gmail_imap_connect", "target_url": token_url},
            )
            deny_box["status"] = st
            deny_box["body"] = body

        t_deny = threading.Thread(target=_req_deny, daemon=True)
        t_deny.start()
        _wait_and_decide(proxy_url, admin_token, "deny")
        t_deny.join(timeout=5.0)
        assert deny_box["status"] == 403
        assert deny_box["body"]["reason"] == "user_denied"
        assert len(oauth_forms) == 0

        # 3. Approve ONCE -> mints access_token with Cache-Control: no-store, no secret leakage.
        once_box: dict[str, Any] = {}

        def _req_once() -> None:
            st, body, hdrs = _http_json(
                f"{proxy_url}/internal/vault/oauth/access-token",
                method="POST",
                token=caller_token,
                body={"card_id": card_id, "action": "gmail_imap_connect", "target_url": token_url},
            )
            once_box["status"] = st
            once_box["body"] = body
            once_box["headers"] = hdrs

        t_once = threading.Thread(target=_req_once, daemon=True)
        t_once.start()
        _wait_and_decide(proxy_url, admin_token, "once")
        t_once.join(timeout=5.0)
        assert once_box["status"] == 200
        assert once_box["headers"].get("cache-control") == "no-store"
        assert once_box["body"]["access_token"] == minted_1
        assert once_box["body"]["email_address"] == "alice@gmail.com"
        assert client_secret not in json.dumps(once_box["body"])
        assert refresh_token not in json.dumps(once_box["body"])

        # 4. Approve PERMANENT + egress_proxy_url -> routes through egress proxy and auto-passes Cron.
        perm_box: dict[str, Any] = {}

        def _req_perm() -> None:
            st, body, _ = _http_json(
                f"{proxy_url}/internal/vault/oauth/access-token",
                method="POST",
                token=caller_token,
                body={
                    "card_id": card_id,
                    "action": "gmail_imap_connect",
                    "target_url": token_url,
                    "egress_proxy_url": egress_url,
                },
            )
            perm_box["status"] = st
            perm_box["body"] = body

        t_perm = threading.Thread(target=_req_perm, daemon=True)
        t_perm.start()
        _wait_and_decide(proxy_url, admin_token, "permanent")
        t_perm.join(timeout=5.0)
        assert perm_box["status"] == 200
        assert perm_box["body"]["access_token"] == minted_2
        assert proxy_hits == [token_url]

        # 5. Upstream HTTP error echoing secrets must be redacted before returning to caller.
        fail_mode["active"] = True
        st_err, err_body, _ = _http_json(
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
        assert st_err == 502
        err_serialized = json.dumps(err_body, ensure_ascii=False)
        assert client_secret not in err_serialized
        assert refresh_token not in err_serialized
        assert "redacted-vault-secret" in err_serialized

        # 6. Zero plaintext leakage in logs.
        all_logs = "\n".join(rec.getMessage() for rec in caplog.records)
        assert client_secret not in all_logs
        assert refresh_token not in all_logs
    finally:
        oauth_srv.shutdown()
        oauth_srv.server_close()
        egress_srv.shutdown()
        egress_srv.server_close()
        proxy_srv.shutdown()
        proxy_srv.server_close()
        repo.close()


def test_gmail_compose_env_and_config_template_wiring_stays_idle_by_default() -> None:
    yaml = YAML(typ="safe")
    compose = yaml.load(COMPOSE_FILE.read_text(encoding="utf-8"))
    core_env = compose["services"]["xmuse-core"]["environment"]
    for key in EXPECTED_EMAIL_ENV_VARS:
        assert key in core_env, f"deploy/docker-compose.yml xmuse-core missing {key}"
        assert core_env[key] == f"${{{key}:-}}", f"{key} must default to empty in compose"

    env_lines: dict[str, str] = {}
    for raw in ENV_EXAMPLE.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        env_lines[k.strip()] = v.strip()
    for key in EXPECTED_EMAIL_ENV_VARS:
        assert key in env_lines, f"deploy/.env.example missing {key}"
        assert env_lines[key] == "", f"deploy/.env.example {key} must stay empty by default"

    tmpl_text = CONFIG_TMPL.read_text(encoding="utf-8")
    assert "# email:" in tmpl_text
    assert "EMAIL_VAULT_CARD_ID" in tmpl_text
    cfg = yaml.load(tmpl_text)
    # Commented-out email section keeps platforms.email absent (idle) unless explicitly enabled.
    assert "email" not in (cfg.get("platforms") or {})
