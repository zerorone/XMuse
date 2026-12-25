"""Behavior tests for XMuse Vault AES-256-GCM encryption, Origin binding, 3-state FSM, and LoginBackend."""

from __future__ import annotations

import base64
import importlib.util
import os
import stat
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from types import ModuleType

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
PLUGIN_DIR = REPO_ROOT / "plugins" / "xmuse-vault-cards"


def _load_vault_plugin() -> ModuleType:
    name = "xmuse_vault_cards_pkg"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(
        name,
        PLUGIN_DIR / "__init__.py",
        submodule_search_locations=[str(PLUGIN_DIR)],
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


vault_pkg = _load_vault_plugin()
crypto_mod = sys.modules["xmuse_vault_cards_pkg.crypto"]
fsm_mod = sys.modules["xmuse_vault_cards_pkg.fsm"]
redaction_mod = sys.modules["xmuse_vault_cards_pkg.redaction"]
store_mod = sys.modules["xmuse_vault_cards_pkg.store"]
approvals_mod = sys.modules["xmuse_vault_cards_pkg.approvals"]


def _test_secret(tag: str) -> str:
    # Low-entropy dynamic construction to avoid static secret scanner false positives.
    return "-".join(["xmuse", tag, "0" * 16])


def _make_store(tmp_path: Path):
    key_path = tmp_path / "vault-master.key"
    raw_key = crypto_mod.ensure_master_key(key_path, auto_create=True)
    cipher = crypto_mod.VaultCipher(raw_key)
    repo = store_mod.SqliteVaultRepository(":memory:")
    store = store_mod.VaultStore(repo, cipher)
    store.migrate()
    return store, repo, cipher, key_path


def test_master_key_permissions_fail_closed(tmp_path: Path) -> None:
    key_path = tmp_path / "vault-master.key"
    created = crypto_mod.ensure_master_key(key_path, auto_create=True)
    assert len(created) == 32
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    assert crypto_mod.ensure_master_key(key_path, auto_create=False) == created

    # Relaxing permissions to 0644 must fail closed.
    os.chmod(key_path, 0o644)
    with pytest.raises(crypto_mod.VaultCryptoError, match="0600"):
        crypto_mod.ensure_master_key(key_path, auto_create=False)

    # Missing file with auto_create=False must fail closed.
    with pytest.raises(crypto_mod.VaultCryptoError, match="missing"):
        crypto_mod.ensure_master_key(tmp_path / "missing.key", auto_create=False)


def test_aes_gcm_aad_prevents_cross_card_and_cross_field_swap(tmp_path: Path) -> None:
    _, _, cipher, _ = _make_store(tmp_path)
    secret_val = _test_secret("pwd")
    blob = cipher.encrypt_field(secret_val, card_id="card_a", field_name="password", key_version=1)
    assert secret_val.encode("utf-8") not in blob
    assert cipher.decrypt_field(blob, card_id="card_a", field_name="password", key_version=1) == secret_val

    # Cross-card replay fails authentication tag.
    with pytest.raises(crypto_mod.VaultCryptoError):
        cipher.decrypt_field(blob, card_id="card_b", field_name="password", key_version=1)

    # Cross-field swap fails authentication tag.
    with pytest.raises(crypto_mod.VaultCryptoError):
        cipher.decrypt_field(blob, card_id="card_a", field_name="token_key", key_version=1)

    # Bit-flip tampering fails authentication tag.
    tampered = bytearray(blob)
    tampered[-1] ^= 0x01
    with pytest.raises(crypto_mod.VaultCryptoError):
        cipher.decrypt_field(bytes(tampered), card_id="card_a", field_name="password", key_version=1)


def test_origin_pattern_strict_binding_and_rfc6238_totp() -> None:
    # Wildcards, userinfo, query, fragment, and path traversal are rejected.
    for bad in (
        "https://*.example.com",
        "https://user:pass@example.com",
        "https://example.com/api?k=1",
        "https://example.com/api#frag",
        "https://example.com/v1/../admin",
        "ftp://example.com",
        "",
    ):
        with pytest.raises(crypto_mod.OriginValidationError):
            crypto_mod.normalize_origin_pattern(bad)

    assert crypto_mod.normalize_origin_pattern("HTTPS://API.Example.COM:443/v1/") == "https://api.example.com/v1"
    assert crypto_mod.url_matches_origin_pattern("https://api.example.com/v1/items", "https://api.example.com/v1")
    assert not crypto_mod.url_matches_origin_pattern("https://api.example.com/v1-evil/items", "https://api.example.com/v1")
    assert not crypto_mod.url_matches_origin_pattern("https://evil.example.com/v1/items", "https://api.example.com/v1")
    assert not crypto_mod.url_matches_origin_pattern("http://api.example.com/v1/items", "https://api.example.com/v1")

    # RFC 6238 Appendix B SHA-1 test vector for secret "12345678901234567890" at t=59 (6-digit suffix of 94287082 -> 287082).
    rfc_seed = base64.b32encode(b"12345678901234567890").decode("ascii")
    assert crypto_mod.generate_totp_code(rfc_seed, for_time=59.0) == "287082"


def test_fsm_total_transition_table_rejects_illegal_pairs() -> None:
    S = fsm_mod.VaultApprovalState
    E = fsm_mod.VaultApprovalEvent

    assert fsm_mod.transition(S.REQUESTED, E.NO_GRANT_AND_INTERACTIVE) == S.AWAITING_USER
    assert fsm_mod.transition(S.AWAITING_USER, E.USER_CLICK_ONCE) == S.APPROVED_ONCE
    assert fsm_mod.transition(S.AWAITING_USER, E.USER_CLICK_PERMANENT) == S.APPROVED_PERMANENT
    assert fsm_mod.transition(S.AWAITING_USER, E.USER_CLICK_DENY) == S.DENIED
    assert fsm_mod.transition(S.AWAITING_USER, E.TIMEOUT_OR_TRANSPORT_ERROR) == S.DENIED
    assert fsm_mod.transition(S.REQUESTED, E.MATCHED_ACTIVE_PERMANENT_GRANT) == S.APPROVED_PERMANENT
    assert fsm_mod.transition(S.REQUESTED, E.UNATTENDED_CRON_WITHOUT_GRANT) == S.DENIED

    # Terminal states and unlisted pairs must raise InvalidVaultTransitionError.
    with pytest.raises(fsm_mod.InvalidVaultTransitionError):
        fsm_mod.transition(S.REQUESTED, E.USER_CLICK_ONCE)
    with pytest.raises(fsm_mod.InvalidVaultTransitionError):
        fsm_mod.transition(S.DENIED, E.USER_CLICK_PERMANENT)
    with pytest.raises(fsm_mod.InvalidVaultTransitionError):
        fsm_mod.transition(S.APPROVED_ONCE, E.USER_CLICK_DENY)


def test_approval_broker_three_states_single_use_lease_cron_and_revocation(tmp_path: Path) -> None:
    store, repo, _, _ = _make_store(tmp_path)
    try:
        card = store.create_card(
            name="GitHub API",
            kind="api_token",
            origin_patterns=["https://api.github.com/user"],
            token_key=_test_secret("gh"),
            header_template="Authorization: Bearer {token}",
        )
        cron_alerts: list[dict] = []
        broker = approvals_mod.ApprovalBroker(
            store,
            approval_timeout_s=0.3,
            lease_ttl_s=60.0,
            on_cron_denied=cron_alerts.append,
        )

        # 1. Unattended Cron without permanent grant MUST fail closed immediately and alert.
        with pytest.raises(approvals_mod.VaultApprovalDeniedError) as exc_cron:
            broker.request_lease(
                card_id=card.card_id,
                target_url="https://api.github.com/user/repos",
                action="http_request",
                is_cron=True,
            )
        assert exc_cron.value.reason == "cron_denied"
        assert len(cron_alerts) == 1

        # 2. Interactive timeout fails closed.
        with pytest.raises(approvals_mod.VaultApprovalDeniedError) as exc_to:
            broker.request_lease(
                card_id=card.card_id,
                target_url="https://api.github.com/user/repos",
                action="http_request",
                timeout_s=0.08,
            )
        assert exc_to.value.reason == "timeout"

        # 3. Interactive `once`: approves once, lease burns atomically on first consume, second call prompts again.
        def _approve_next(decision: str) -> None:
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                pending = broker.list_pending()
                if pending:
                    assert [b["label"] for b in pending[0]["buttons"]] == [
                        "授权（本次）",
                        "一次点击永久授权",
                        "拒绝",
                    ]
                    broker.decide(pending[0]["approval_id"], decision)
                    return
                time.sleep(0.01)

        t1 = threading.Thread(target=_approve_next, args=("once",), daemon=True)
        t1.start()
        lease1 = broker.request_lease(
            card_id=card.card_id,
            target_url="https://api.github.com/user/repos",
            action="http_request",
            timeout_s=2.0,
        )
        t1.join(timeout=2.0)
        broker.consume_lease(
            lease1.lease_id,
            card_id=card.card_id,
            origin="https://api.github.com",
            action="http_request",
        )
        # Re-consuming the same lease MUST fail.
        with pytest.raises(approvals_mod.VaultLeaseError):
            broker.consume_lease(
                lease1.lease_id,
                card_id=card.card_id,
                origin="https://api.github.com",
                action="http_request",
            )

        # 4. Interactive `deny`: returns non-retryable structured denial.
        t2 = threading.Thread(target=_approve_next, args=("deny",), daemon=True)
        t2.start()
        with pytest.raises(approvals_mod.VaultApprovalDeniedError) as exc_deny:
            broker.request_lease(
                card_id=card.card_id,
                target_url="https://api.github.com/user/repos",
                action="http_request",
                timeout_s=2.0,
            )
        t2.join(timeout=2.0)
        assert exc_deny.value.reason == "user_denied"
        assert exc_deny.value.to_dict()["retryable"] is False

        # 5. Interactive `permanent`: persists grant so subsequent interactive + Cron requests auto-pass.
        t3 = threading.Thread(target=_approve_next, args=("permanent",), daemon=True)
        t3.start()
        lease_perm = broker.request_lease(
            card_id=card.card_id,
            target_url="https://api.github.com/user/repos",
            action="http_request",
            timeout_s=2.0,
        )
        t3.join(timeout=2.0)
        assert lease_perm.grant_mode == "permanent"

        # Subsequent Cron request for exact (card, origin, action) auto-passes with zero interruption.
        lease_auto = broker.request_lease(
            card_id=card.card_id,
            target_url="https://api.github.com/user/repos",
            action="http_request",
            is_cron=True,
        )
        assert lease_auto.grant_mode == "permanent"

        # Different action does NOT inherit the permanent grant.
        with pytest.raises(approvals_mod.VaultApprovalDeniedError) as exc_diff_act:
            broker.request_lease(
                card_id=card.card_id,
                target_url="https://api.github.com/user/repos",
                action="delete_repo",
                is_cron=True,
            )
        assert exc_diff_act.value.reason == "cron_denied"

        # 6. Revoking permanent grant immediately restores fail-closed enforcement.
        grants = store.list_grants()
        assert len(grants) == 1
        assert store.revoke_grant(grants[0].grant_id) is True
        with pytest.raises(approvals_mod.VaultApprovalDeniedError) as exc_revoked:
            broker.request_lease(
                card_id=card.card_id,
                target_url="https://api.github.com/user/repos",
                action="http_request",
                is_cron=True,
            )
        assert exc_revoked.value.reason == "cron_denied"

        # 7. Audit log captured all decisions with zero plaintext secrets.
        audits = store.list_audits(limit=50)
        decisions = {a.decision for a in audits}
        assert {"cron_denied", "timeout", "once", "deny", "permanent", "auto_permanent"}.issubset(decisions)
        assert _test_secret("gh") not in str([a.to_dict() for a in audits])
    finally:
        repo.close()


def test_login_backend_contract_origin_binding_and_redaction_hook(tmp_path: Path) -> None:
    redaction_mod.clear_vault_secrets()
    store, repo, _, _ = _make_store(tmp_path)
    try:
        pwd = _test_secret("loginpwd")
        otp_seed = base64.b32encode(b"12345678901234567890").decode("ascii")
        card = store.create_card(
            name="Portal Login",
            kind="login",
            origin_patterns=["https://app.example.com", "https://admin.example.com"],
            username="alice@example.com",
            password=pwd,
            totp_secret=otp_seed,
        )
        broker = approvals_mod.ApprovalBroker(store, approval_timeout_s=2.0)
        backend = vault_pkg.XMuseVaultLoginBackend(broker=broker, is_cron_fn=lambda: False)

        # Hermes static_name() invariant: plain string class attributes, no descriptors.
        assert isinstance(type(backend).__dict__["name"], str)
        assert type(backend).__dict__["name"] == "xmuse_vault"
        assert type(backend).__dict__["prefix"] == "xmuse_vault:"
        assert type(backend).__dict__["needs_unlock"] is False

        # Multi-origin login card yields one unforgeable handle per exact origin.
        items = backend.list_items()
        assert len(items) == 2
        origins = {item.origin for item in items}
        assert origins == {"https://app.example.com", "https://admin.example.com"}
        for item in items:
            assert item.allowed_origins == (item.origin,)
            assert item.identifier is None
            assert item.has_otp is True
            assert "alice@example.com" not in str(item)
            assert pwd not in str(item)
            meta = backend.get_meta(item.id)
            assert meta == item

        # Grant permanent access ONLY for app.example.com, NOT admin.example.com.
        store.grant_permanent(
            card_id=card.card_id,
            origin="https://app.example.com",
            action="browser_fill_password",
        )
        app_handle = next(i.id for i in items if i.origin == "https://app.example.com")
        admin_handle = next(i.id for i in items if i.origin == "https://admin.example.com")

        assert backend.resolve_password(app_handle) == pwd

        # admin.example.com handle has no permanent grant and must fail closed on Cron.
        cron_backend = vault_pkg.XMuseVaultLoginBackend(broker=broker, is_cron_fn=lambda: True)
        with pytest.raises(approvals_mod.VaultApprovalDeniedError):
            cron_backend.resolve_password(admin_handle)

        # Secondary redaction hook scrubs raw, URL-encoded (with special chars), Base64, and short secrets.
        special_secret = f"{pwd}+=/&?"
        redaction_mod.register_vault_secret(special_secret)
        redaction_mod.register_vault_secret("p@1")
        url_encoded = urllib.parse.quote(special_secret, safe="")
        assert url_encoded != special_secret
        leaked_payload = (
            f"raw={special_secret} "
            f"url={url_encoded} "
            f"b64={base64.b64encode(special_secret.encode('utf-8')).decode('ascii')} "
            f"short=p@1"
        )
        scrubbed = vault_pkg.transform_tool_result_hook(
            tool_name="terminal", args={}, result=leaked_payload
        )
        assert scrubbed is not None
        assert special_secret not in scrubbed
        assert url_encoded not in scrubbed
        assert base64.b64encode(special_secret.encode("utf-8")).decode("ascii") not in scrubbed
        assert "p@1" not in scrubbed
        assert vault_pkg.REDACTED_VAULT_VALUE in scrubbed
    finally:
        redaction_mod.clear_vault_secrets()
        repo.close()


def test_atomic_permanent_grant_audit_rollback_and_update_validation(tmp_path: Path) -> None:
    store, repo, _, _ = _make_store(tmp_path)
    try:
        card = store.create_card(
            name="Atomic Card",
            kind="api_token",
            origin_patterns=["https://api.example.com"],
            token_key=_test_secret("atom"),
        )
        # update_card must reject clearing required secret field.
        with pytest.raises(store_mod.VaultStoreError):
            store.update_card(card.card_id, token_key="")

        # Simulate real SQLite audit INSERT failure (via trigger) so transaction rollback is tested end-to-end.
        broker = approvals_mod.ApprovalBroker(store, approval_timeout_s=2.0)
        errors: list[Exception] = []

        def _req() -> None:
            try:
                broker.request_lease(
                    card_id=card.card_id,
                    target_url="https://api.example.com/v1",
                    action="http_request",
                )
            except Exception as exc:
                errors.append(exc)

        th = threading.Thread(target=_req, daemon=True)
        th.start()
        pending_id = None
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            items = broker.list_pending()
            if items:
                pending_id = items[0]["approval_id"]
                break
            time.sleep(0.01)
        assert pending_id is not None

        with repo._lock, repo._conn:
            repo._conn.execute(
                """
                CREATE TRIGGER fail_audit_once
                BEFORE INSERT ON vault_audit_log
                BEGIN
                    SELECT RAISE(ABORT, 'simulated audit failure');
                END;
                """
            )
        try:
            with pytest.raises(Exception, match="simulated audit failure"):
                broker.decide(pending_id, "permanent")
        finally:
            with repo._lock, repo._conn:
                repo._conn.execute("DROP TRIGGER IF EXISTS fail_audit_once")

        # Still pending, zero orphan permanent grants, zero partial audits.
        assert len(broker.list_pending()) == 1
        assert store.list_grants() == []
        assert store.list_audits() == []

        # Retry decide after DB recovers succeeds atomically and wakes caller.
        res = broker.decide(pending_id, "permanent")
        assert res["state"] == "APPROVED_PERMANENT"
        th.join(timeout=2.0)
        assert errors == []
        assert len(store.list_grants()) == 1
        assert len(store.list_audits()) == 1
    finally:
        repo.close()


def test_slow_permanent_commit_past_deadline_keeps_waiter_and_db_consistent(tmp_path: Path) -> None:
    store, repo, _, _ = _make_store(tmp_path)
    try:
        card = store.create_card(
            name="Deadline Race Card",
            kind="api_token",
            origin_patterns=["https://api.example.com"],
            token_key=_test_secret("race"),
        )
        orig_fn = store.grant_permanent_with_audit

        def _slow_commit(**kwargs: Any) -> Any:
            time.sleep(0.18)
            return orig_fn(**kwargs)

        store.grant_permanent_with_audit = _slow_commit  # type: ignore[method-assign]
        broker = approvals_mod.ApprovalBroker(store, approval_timeout_s=0.12)
        outcome: dict[str, Any] = {}

        def _waiter() -> None:
            try:
                outcome["lease"] = broker.request_lease(
                    card_id=card.card_id,
                    target_url="https://api.example.com/v1",
                    action="http_request",
                )
            except Exception as exc:
                outcome["error"] = exc

        th = threading.Thread(target=_waiter, daemon=True)
        th.start()
        pending_id = None
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            items = broker.list_pending()
            if items:
                pending_id = items[0]["approval_id"]
                break
            time.sleep(0.005)
        assert pending_id is not None

        # Decide before deadline, but DB commit finishes after the 120ms timeout.
        decided = broker.decide(pending_id, "permanent")
        assert decided["state"] == "APPROVED_PERMANENT"
        th.join(timeout=2.0)

        # Waiter MUST observe the committed APPROVED_PERMANENT lease (never timeout while DB has active grant).
        assert "error" not in outcome, f"unexpected waiter error: {outcome.get('error')}"
        assert outcome["lease"].grant_mode == "permanent"
        assert len(store.list_grants()) == 1
    finally:
        repo.close()


def test_cron_detection_uses_hermes_session_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("XMUSE_VAULT_IS_CRON", raising=False)
    monkeypatch.delenv("HERMES_CRON_SESSION", raising=False)
    assert vault_pkg._detect_is_cron() is False
    monkeypatch.setenv("HERMES_CRON_SESSION", "1")
    assert vault_pkg._detect_is_cron() is True
    monkeypatch.delenv("HERMES_CRON_SESSION", raising=False)

    # Also verify gateway.session_context.get_session_env path (Hermes ContextVar contract).
    import types

    fake_gw = types.ModuleType("gateway")
    fake_sc = types.ModuleType("gateway.session_context")
    fake_sc.get_session_env = lambda key, default="": "1" if key == "HERMES_CRON_SESSION" else default  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "gateway", fake_gw)
    monkeypatch.setitem(sys.modules, "gateway.session_context", fake_sc)
    assert vault_pkg._detect_is_cron() is True
