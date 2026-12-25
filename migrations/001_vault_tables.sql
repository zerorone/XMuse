-- XMuse Zero-Knowledge Credential Card Vault schema (PostgreSQL 18).
-- Plaintext secrets are NEVER stored in PostgreSQL; all secret columns hold
-- AES-256-GCM ciphertexts with AAD bound to `card_id|field_name|v{key_version}`.

CREATE TABLE IF NOT EXISTS credential_cards (
    card_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('login', 'api_token', 'oauth')),
    origin_patterns TEXT[] NOT NULL CHECK (cardinality(origin_patterns) > 0),
    username_enc BYTEA,
    password_enc BYTEA,
    token_key_enc BYTEA,
    totp_secret_enc BYTEA,
    header_template TEXT,
    key_version INT NOT NULL DEFAULT 1 CHECK (key_version >= 1),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS credential_grants (
    grant_id TEXT PRIMARY KEY,
    card_id TEXT NOT NULL REFERENCES credential_cards(card_id) ON DELETE CASCADE,
    origin TEXT NOT NULL,
    action TEXT NOT NULL,
    grant_mode TEXT NOT NULL CHECK (grant_mode = 'permanent'),
    created_by TEXT NOT NULL DEFAULT 'owner',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_credential_grants_active
    ON credential_grants (card_id, origin, action)
    WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_credential_grants_card_id
    ON credential_grants (card_id);

CREATE TABLE IF NOT EXISTS vault_audit_log (
    audit_id TEXT PRIMARY KEY,
    card_id TEXT NOT NULL,
    origin TEXT NOT NULL,
    action TEXT NOT NULL,
    cell_id TEXT,
    decision TEXT NOT NULL CHECK (
        decision IN ('once', 'permanent', 'deny', 'timeout', 'auto_permanent', 'cron_denied')
    ),
    outcome TEXT NOT NULL,
    latency_ms INT NOT NULL DEFAULT 0 CHECK (latency_ms >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_vault_audit_log_created_at
    ON vault_audit_log (created_at DESC);
