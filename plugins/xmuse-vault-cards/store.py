"""Encrypted Vault persistence layer (PostgreSQL 18 production + SQLite test repository)."""

from __future__ import annotations

import json
import re
import secrets
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Protocol

from .crypto import (
    DEFAULT_KEY_VERSION,
    VaultCipher,
    VaultCryptoError,
    normalize_origin_pattern,
    origin_handle_token,
    validate_origin_patterns,
)

CARD_KINDS: tuple[str, ...] = ("login", "api_token", "oauth")
DEFAULT_HEADER_TEMPLATE = "Authorization: Bearer {token}"
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]+$")
_MIGRATION_PATH = Path(__file__).resolve().parents[2] / "migrations" / "001_vault_tables.sql"


class VaultStoreError(ValueError):
    """Raised on invalid card/grant input or storage invariant violations."""


def validate_header_template(template: str | None, *, kind: str) -> str | None:
    if template is None or not template.strip():
        return DEFAULT_HEADER_TEMPLATE if kind in ("api_token", "oauth") else None
    raw = template.strip()
    if "\r" in raw or "\n" in raw or "\x00" in raw:
        raise VaultStoreError("header_template must not contain CR/LF/NUL characters")
    if ":" not in raw:
        raise VaultStoreError("header_template must have the format 'Header-Name: value'")
    name, val = raw.split(":", 1)
    header_name = name.strip()
    header_val = val.strip()
    if not _HEADER_NAME_RE.fullmatch(header_name):
        raise VaultStoreError(f"invalid HTTP header name in header_template: {header_name!r}")
    if "{token}" not in header_val:
        raise VaultStoreError("header_template value must contain '{token}' placeholder")
    return f"{header_name}: {header_val}"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(12)}"


@dataclass(frozen=True)
class CredentialCardMeta:
    """Metadata-only view of a stored credential card (NEVER contains plaintext secrets)."""

    card_id: str
    name: str
    kind: str
    origin_patterns: tuple[str, ...]
    header_template: str | None
    has_username: bool
    has_password: bool
    has_token: bool
    has_totp: bool
    key_version: int
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "card_id": self.card_id,
            "name": self.name,
            "kind": self.kind,
            "origin_patterns": list(self.origin_patterns),
            "header_template": self.header_template,
            "has_username": self.has_username,
            "has_password": self.has_password,
            "has_token": self.has_token,
            "has_totp": self.has_totp,
            "key_version": self.key_version,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True)
class CredentialCardRow:
    meta: CredentialCardMeta
    username_enc: bytes | None
    password_enc: bytes | None
    token_key_enc: bytes | None
    totp_secret_enc: bytes | None


@dataclass(frozen=True)
class CredentialGrant:
    grant_id: str
    card_id: str
    origin: str
    action: str
    grant_mode: str
    created_by: str
    created_at: str
    revoked_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "grant_id": self.grant_id,
            "card_id": self.card_id,
            "origin": self.origin,
            "action": self.action,
            "grant_mode": self.grant_mode,
            "created_by": self.created_by,
            "created_at": self.created_at,
            "revoked_at": self.revoked_at,
        }


@dataclass(frozen=True)
class VaultAuditEntry:
    audit_id: str
    card_id: str
    origin: str
    action: str
    cell_id: str | None
    decision: str
    outcome: str
    latency_ms: int
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "audit_id": self.audit_id,
            "card_id": self.card_id,
            "origin": self.origin,
            "action": self.action,
            "cell_id": self.cell_id,
            "decision": self.decision,
            "outcome": self.outcome,
            "latency_ms": self.latency_ms,
            "created_at": self.created_at,
        }


class VaultRepository(Protocol):
    def migrate(self) -> None: ...
    def insert_card(self, row: CredentialCardRow) -> None: ...
    def update_card(self, row: CredentialCardRow) -> bool: ...
    def delete_card(self, card_id: str) -> bool: ...
    def get_card(self, card_id: str) -> CredentialCardRow | None: ...
    def list_cards(self) -> list[CredentialCardRow]: ...
    def find_active_grant(self, card_id: str, origin: str, action: str) -> CredentialGrant | None: ...
    def create_permanent_grant(
        self, *, grant_id: str, card_id: str, origin: str, action: str, created_by: str, created_at: str
    ) -> CredentialGrant: ...
    def create_permanent_grant_with_audit(
        self,
        *,
        grant_id: str,
        card_id: str,
        origin: str,
        action: str,
        created_by: str,
        created_at: str,
        audit_entry: VaultAuditEntry,
    ) -> CredentialGrant: ...
    def list_grants(self, *, include_revoked: bool = False) -> list[CredentialGrant]: ...
    def revoke_grant(self, grant_id: str, revoked_at: str) -> bool: ...
    def insert_audit(self, entry: VaultAuditEntry) -> None: ...
    def list_audits(self, *, limit: int = 100) -> list[VaultAuditEntry]: ...


def _bytes_or_none(val: Any) -> bytes | None:
    if val is None:
        return None
    return bytes(val)


def _iso_str(val: Any) -> str:
    if isinstance(val, datetime):
        return val.astimezone(timezone.utc).isoformat()
    return str(val)


class SqliteVaultRepository:
    """Self-contained SQLite repository mirroring PostgreSQL schema constraints for offline tests."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def migrate(self) -> None:
        with self._lock, self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS credential_cards (
                    card_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    kind TEXT NOT NULL CHECK (kind IN ('login', 'api_token', 'oauth')),
                    origin_patterns TEXT NOT NULL,
                    username_enc BLOB,
                    password_enc BLOB,
                    token_key_enc BLOB,
                    totp_secret_enc BLOB,
                    header_template TEXT,
                    key_version INTEGER NOT NULL DEFAULT 1 CHECK (key_version >= 1),
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS credential_grants (
                    grant_id TEXT PRIMARY KEY,
                    card_id TEXT NOT NULL REFERENCES credential_cards(card_id) ON DELETE CASCADE,
                    origin TEXT NOT NULL,
                    action TEXT NOT NULL,
                    grant_mode TEXT NOT NULL CHECK (grant_mode = 'permanent'),
                    created_by TEXT NOT NULL DEFAULT 'owner',
                    created_at TEXT NOT NULL,
                    revoked_at TEXT NULL
                );
                CREATE UNIQUE INDEX IF NOT EXISTS uq_credential_grants_active
                    ON credential_grants (card_id, origin, action)
                    WHERE revoked_at IS NULL;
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
                    latency_ms INTEGER NOT NULL DEFAULT 0 CHECK (latency_ms >= 0),
                    created_at TEXT NOT NULL
                );
                """
            )

    @staticmethod
    def _row_to_card(row: sqlite3.Row) -> CredentialCardRow:
        patterns = tuple(json.loads(row["origin_patterns"]))
        u_enc = _bytes_or_none(row["username_enc"])
        p_enc = _bytes_or_none(row["password_enc"])
        t_enc = _bytes_or_none(row["token_key_enc"])
        o_enc = _bytes_or_none(row["totp_secret_enc"])
        meta = CredentialCardMeta(
            card_id=row["card_id"],
            name=row["name"],
            kind=row["kind"],
            origin_patterns=patterns,
            header_template=row["header_template"],
            has_username=u_enc is not None,
            has_password=p_enc is not None,
            has_token=t_enc is not None,
            has_totp=o_enc is not None,
            key_version=int(row["key_version"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )
        return CredentialCardRow(
            meta=meta,
            username_enc=u_enc,
            password_enc=p_enc,
            token_key_enc=t_enc,
            totp_secret_enc=o_enc,
        )

    def insert_card(self, row: CredentialCardRow) -> None:
        m = row.meta
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO credential_cards (
                    card_id, name, kind, origin_patterns,
                    username_enc, password_enc, token_key_enc, totp_secret_enc,
                    header_template, key_version, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    m.card_id,
                    m.name,
                    m.kind,
                    json.dumps(list(m.origin_patterns)),
                    row.username_enc,
                    row.password_enc,
                    row.token_key_enc,
                    row.totp_secret_enc,
                    m.header_template,
                    m.key_version,
                    m.created_at,
                    m.updated_at,
                ),
            )

    def update_card(self, row: CredentialCardRow) -> bool:
        m = row.meta
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                UPDATE credential_cards
                SET name = ?, kind = ?, origin_patterns = ?,
                    username_enc = ?, password_enc = ?, token_key_enc = ?, totp_secret_enc = ?,
                    header_template = ?, key_version = ?, updated_at = ?
                WHERE card_id = ?
                """,
                (
                    m.name,
                    m.kind,
                    json.dumps(list(m.origin_patterns)),
                    row.username_enc,
                    row.password_enc,
                    row.token_key_enc,
                    row.totp_secret_enc,
                    m.header_template,
                    m.key_version,
                    m.updated_at,
                    m.card_id,
                ),
            )
            return cur.rowcount > 0

    def delete_card(self, card_id: str) -> bool:
        with self._lock, self._conn:
            cur = self._conn.execute("DELETE FROM credential_cards WHERE card_id = ?", (card_id,))
            return cur.rowcount > 0

    def get_card(self, card_id: str) -> CredentialCardRow | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM credential_cards WHERE card_id = ?", (card_id,)
            ).fetchone()
            return self._row_to_card(row) if row is not None else None

    def list_cards(self) -> list[CredentialCardRow]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM credential_cards ORDER BY created_at DESC, card_id ASC"
            ).fetchall()
            return [self._row_to_card(r) for r in rows]

    def find_active_grant(self, card_id: str, origin: str, action: str) -> CredentialGrant | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM credential_grants
                WHERE card_id = ? AND origin = ? AND action = ? AND revoked_at IS NULL
                LIMIT 1
                """,
                (card_id, origin, action),
            ).fetchone()
            return self._row_to_grant(row) if row is not None else None

    @staticmethod
    def _row_to_grant(row: sqlite3.Row) -> CredentialGrant:
        return CredentialGrant(
            grant_id=row["grant_id"],
            card_id=row["card_id"],
            origin=row["origin"],
            action=row["action"],
            grant_mode=row["grant_mode"],
            created_by=row["created_by"],
            created_at=row["created_at"],
            revoked_at=row["revoked_at"],
        )

    def create_permanent_grant(
        self, *, grant_id: str, card_id: str, origin: str, action: str, created_by: str, created_at: str
    ) -> CredentialGrant:
        with self._lock, self._conn:
            existing = self._conn.execute(
                """
                SELECT * FROM credential_grants
                WHERE card_id = ? AND origin = ? AND action = ? AND revoked_at IS NULL
                LIMIT 1
                """,
                (card_id, origin, action),
            ).fetchone()
            if existing is not None:
                return self._row_to_grant(existing)
            self._conn.execute(
                """
                INSERT INTO credential_grants (
                    grant_id, card_id, origin, action, grant_mode, created_by, created_at, revoked_at
                ) VALUES (?, ?, ?, ?, 'permanent', ?, ?, NULL)
                """,
                (grant_id, card_id, origin, action, created_by, created_at),
            )
            return CredentialGrant(
                grant_id=grant_id,
                card_id=card_id,
                origin=origin,
                action=action,
                grant_mode="permanent",
                created_by=created_by,
                created_at=created_at,
                revoked_at=None,
            )

    def create_permanent_grant_with_audit(
        self,
        *,
        grant_id: str,
        card_id: str,
        origin: str,
        action: str,
        created_by: str,
        created_at: str,
        audit_entry: VaultAuditEntry,
    ) -> CredentialGrant:
        with self._lock, self._conn:
            existing = self._conn.execute(
                """
                SELECT * FROM credential_grants
                WHERE card_id = ? AND origin = ? AND action = ? AND revoked_at IS NULL
                LIMIT 1
                """,
                (card_id, origin, action),
            ).fetchone()
            if existing is not None:
                grant = self._row_to_grant(existing)
            else:
                self._conn.execute(
                    """
                    INSERT INTO credential_grants (
                        grant_id, card_id, origin, action, grant_mode, created_by, created_at, revoked_at
                    ) VALUES (?, ?, ?, ?, 'permanent', ?, ?, NULL)
                    """,
                    (grant_id, card_id, origin, action, created_by, created_at),
                )
                grant = CredentialGrant(
                    grant_id=grant_id,
                    card_id=card_id,
                    origin=origin,
                    action=action,
                    grant_mode="permanent",
                    created_by=created_by,
                    created_at=created_at,
                    revoked_at=None,
                )
            self._conn.execute(
                """
                INSERT INTO vault_audit_log (
                    audit_id, card_id, origin, action, cell_id, decision, outcome, latency_ms, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    audit_entry.audit_id,
                    audit_entry.card_id,
                    audit_entry.origin,
                    audit_entry.action,
                    audit_entry.cell_id,
                    audit_entry.decision,
                    audit_entry.outcome,
                    audit_entry.latency_ms,
                    audit_entry.created_at,
                ),
            )
            return grant

    def list_grants(self, *, include_revoked: bool = False) -> list[CredentialGrant]:
        query = (
            "SELECT * FROM credential_grants ORDER BY created_at DESC"
            if include_revoked
            else "SELECT * FROM credential_grants WHERE revoked_at IS NULL ORDER BY created_at DESC"
        )
        with self._lock:
            rows = self._conn.execute(query).fetchall()
            return [self._row_to_grant(r) for r in rows]

    def revoke_grant(self, grant_id: str, revoked_at: str) -> bool:
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE credential_grants SET revoked_at = ? WHERE grant_id = ? AND revoked_at IS NULL",
                (revoked_at, grant_id),
            )
            return cur.rowcount > 0

    def insert_audit(self, entry: VaultAuditEntry) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO vault_audit_log (
                    audit_id, card_id, origin, action, cell_id, decision, outcome, latency_ms, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.audit_id,
                    entry.card_id,
                    entry.origin,
                    entry.action,
                    entry.cell_id,
                    entry.decision,
                    entry.outcome,
                    entry.latency_ms,
                    entry.created_at,
                ),
            )

    def list_audits(self, *, limit: int = 100) -> list[VaultAuditEntry]:
        bounded = max(1, min(500, int(limit)))
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM vault_audit_log ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (bounded,),
            ).fetchall()
            return [
                VaultAuditEntry(
                    audit_id=r["audit_id"],
                    card_id=r["card_id"],
                    origin=r["origin"],
                    action=r["action"],
                    cell_id=r["cell_id"],
                    decision=r["decision"],
                    outcome=r["outcome"],
                    latency_ms=int(r["latency_ms"]),
                    created_at=r["created_at"],
                )
                for r in rows
            ]


class PostgresVaultRepository:
    """PostgreSQL 18 repository executing migrations/001_vault_tables.sql via psycopg."""

    def __init__(self, dsn: str, *, migration_path: Path | None = None) -> None:
        self._dsn = dsn
        self._migration_path = migration_path or _MIGRATION_PATH

    def _connect(self) -> Any:
        import psycopg
        from psycopg.rows import dict_row

        return psycopg.connect(self._dsn, row_factory=dict_row)

    def migrate(self) -> None:
        sql_path = self._migration_path
        if not sql_path.is_file():
            alt = Path("/opt/xmuse/migrations/001_vault_tables.sql")
            if alt.is_file():
                sql_path = alt
        ddl = sql_path.read_text(encoding="utf-8")
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(ddl)
            conn.commit()

    @staticmethod
    def _row_to_card(row: dict[str, Any]) -> CredentialCardRow:
        u_enc = _bytes_or_none(row["username_enc"])
        p_enc = _bytes_or_none(row["password_enc"])
        t_enc = _bytes_or_none(row["token_key_enc"])
        o_enc = _bytes_or_none(row["totp_secret_enc"])
        meta = CredentialCardMeta(
            card_id=str(row["card_id"]),
            name=str(row["name"]),
            kind=str(row["kind"]),
            origin_patterns=tuple(row["origin_patterns"] or ()),
            header_template=row["header_template"],
            has_username=u_enc is not None,
            has_password=p_enc is not None,
            has_token=t_enc is not None,
            has_totp=o_enc is not None,
            key_version=int(row["key_version"]),
            created_at=_iso_str(row["created_at"]),
            updated_at=_iso_str(row["updated_at"]),
        )
        return CredentialCardRow(
            meta=meta,
            username_enc=u_enc,
            password_enc=p_enc,
            token_key_enc=t_enc,
            totp_secret_enc=o_enc,
        )

    def insert_card(self, row: CredentialCardRow) -> None:
        m = row.meta
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO credential_cards (
                    card_id, name, kind, origin_patterns,
                    username_enc, password_enc, token_key_enc, totp_secret_enc,
                    header_template, key_version, created_at, updated_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    m.card_id,
                    m.name,
                    m.kind,
                    list(m.origin_patterns),
                    row.username_enc,
                    row.password_enc,
                    row.token_key_enc,
                    row.totp_secret_enc,
                    m.header_template,
                    m.key_version,
                    m.created_at,
                    m.updated_at,
                ),
            )
            conn.commit()

    def update_card(self, row: CredentialCardRow) -> bool:
        m = row.meta
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                UPDATE credential_cards
                SET name = %s, kind = %s, origin_patterns = %s,
                    username_enc = %s, password_enc = %s, token_key_enc = %s, totp_secret_enc = %s,
                    header_template = %s, key_version = %s, updated_at = %s
                WHERE card_id = %s
                """,
                (
                    m.name,
                    m.kind,
                    list(m.origin_patterns),
                    row.username_enc,
                    row.password_enc,
                    row.token_key_enc,
                    row.totp_secret_enc,
                    m.header_template,
                    m.key_version,
                    m.updated_at,
                    m.card_id,
                ),
            )
            updated = cur.rowcount > 0
            conn.commit()
            return updated

    def delete_card(self, card_id: str) -> bool:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("DELETE FROM credential_cards WHERE card_id = %s", (card_id,))
            deleted = cur.rowcount > 0
            conn.commit()
            return deleted

    def get_card(self, card_id: str) -> CredentialCardRow | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM credential_cards WHERE card_id = %s", (card_id,))
            row = cur.fetchone()
            return self._row_to_card(row) if row is not None else None

    def list_cards(self) -> list[CredentialCardRow]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM credential_cards ORDER BY created_at DESC, card_id ASC")
            return [self._row_to_card(r) for r in cur.fetchall()]

    @staticmethod
    def _row_to_grant(row: dict[str, Any]) -> CredentialGrant:
        return CredentialGrant(
            grant_id=str(row["grant_id"]),
            card_id=str(row["card_id"]),
            origin=str(row["origin"]),
            action=str(row["action"]),
            grant_mode=str(row["grant_mode"]),
            created_by=str(row["created_by"]),
            created_at=_iso_str(row["created_at"]),
            revoked_at=_iso_str(row["revoked_at"]) if row["revoked_at"] is not None else None,
        )

    def find_active_grant(self, card_id: str, origin: str, action: str) -> CredentialGrant | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT * FROM credential_grants
                WHERE card_id = %s AND origin = %s AND action = %s AND revoked_at IS NULL
                LIMIT 1
                """,
                (card_id, origin, action),
            )
            row = cur.fetchone()
            return self._row_to_grant(row) if row is not None else None

    def create_permanent_grant(
        self, *, grant_id: str, card_id: str, origin: str, action: str, created_by: str, created_at: str
    ) -> CredentialGrant:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO credential_grants (
                    grant_id, card_id, origin, action, grant_mode, created_by, created_at, revoked_at
                ) VALUES (%s, %s, %s, %s, 'permanent', %s, %s, NULL)
                ON CONFLICT (card_id, origin, action) WHERE revoked_at IS NULL DO NOTHING
                """,
                (grant_id, card_id, origin, action, created_by, created_at),
            )
            cur.execute(
                """
                SELECT * FROM credential_grants
                WHERE card_id = %s AND origin = %s AND action = %s AND revoked_at IS NULL
                LIMIT 1
                """,
                (card_id, origin, action),
            )
            row = cur.fetchone()
            conn.commit()
            assert row is not None
            return self._row_to_grant(row)

    def create_permanent_grant_with_audit(
        self,
        *,
        grant_id: str,
        card_id: str,
        origin: str,
        action: str,
        created_by: str,
        created_at: str,
        audit_entry: VaultAuditEntry,
    ) -> CredentialGrant:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO credential_grants (
                    grant_id, card_id, origin, action, grant_mode, created_by, created_at, revoked_at
                ) VALUES (%s, %s, %s, %s, 'permanent', %s, %s, NULL)
                ON CONFLICT (card_id, origin, action) WHERE revoked_at IS NULL DO NOTHING
                """,
                (grant_id, card_id, origin, action, created_by, created_at),
            )
            cur.execute(
                """
                SELECT * FROM credential_grants
                WHERE card_id = %s AND origin = %s AND action = %s AND revoked_at IS NULL
                LIMIT 1
                """,
                (card_id, origin, action),
            )
            row = cur.fetchone()
            cur.execute(
                """
                INSERT INTO vault_audit_log (
                    audit_id, card_id, origin, action, cell_id, decision, outcome, latency_ms, created_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    audit_entry.audit_id,
                    audit_entry.card_id,
                    audit_entry.origin,
                    audit_entry.action,
                    audit_entry.cell_id,
                    audit_entry.decision,
                    audit_entry.outcome,
                    audit_entry.latency_ms,
                    audit_entry.created_at,
                ),
            )
            conn.commit()
            assert row is not None
            return self._row_to_grant(row)

    def list_grants(self, *, include_revoked: bool = False) -> list[CredentialGrant]:
        sql = (
            "SELECT * FROM credential_grants ORDER BY created_at DESC"
            if include_revoked
            else "SELECT * FROM credential_grants WHERE revoked_at IS NULL ORDER BY created_at DESC"
        )
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(sql)
            return [self._row_to_grant(r) for r in cur.fetchall()]

    def revoke_grant(self, grant_id: str, revoked_at: str) -> bool:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "UPDATE credential_grants SET revoked_at = %s WHERE grant_id = %s AND revoked_at IS NULL",
                (revoked_at, grant_id),
            )
            revoked = cur.rowcount > 0
            conn.commit()
            return revoked

    def insert_audit(self, entry: VaultAuditEntry) -> None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO vault_audit_log (
                    audit_id, card_id, origin, action, cell_id, decision, outcome, latency_ms, created_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    entry.audit_id,
                    entry.card_id,
                    entry.origin,
                    entry.action,
                    entry.cell_id,
                    entry.decision,
                    entry.outcome,
                    entry.latency_ms,
                    entry.created_at,
                ),
            )
            conn.commit()

    def list_audits(self, *, limit: int = 100) -> list[VaultAuditEntry]:
        bounded = max(1, min(500, int(limit)))
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM vault_audit_log ORDER BY created_at DESC LIMIT %s",
                (bounded,),
            )
            return [
                VaultAuditEntry(
                    audit_id=str(r["audit_id"]),
                    card_id=str(r["card_id"]),
                    origin=str(r["origin"]),
                    action=str(r["action"]),
                    cell_id=r["cell_id"],
                    decision=str(r["decision"]),
                    outcome=str(r["outcome"]),
                    latency_ms=int(r["latency_ms"]),
                    created_at=_iso_str(r["created_at"]),
                )
                for r in cur.fetchall()
            ]


class VaultStore:
    """High-level encrypted credential card, permanent grant, and audit log store."""

    def __init__(self, repo: VaultRepository, cipher: VaultCipher) -> None:
        self.repo = repo
        self.cipher = cipher

    def migrate(self) -> None:
        self.repo.migrate()

    def create_card(
        self,
        *,
        name: str,
        kind: str,
        origin_patterns: Iterable[str],
        username: str | None = None,
        password: str | None = None,
        token_key: str | None = None,
        totp_secret: str | None = None,
        header_template: str | None = None,
        card_id: str | None = None,
    ) -> CredentialCardMeta:
        clean_name = (name or "").strip()
        if not clean_name:
            raise VaultStoreError("card name must not be empty")
        if kind not in CARD_KINDS:
            raise VaultStoreError(f"unsupported card kind {kind!r}; expected one of {CARD_KINDS}")
        patterns = tuple(validate_origin_patterns(origin_patterns))
        validated_header = validate_header_template(header_template, kind=kind)

        if kind == "login" and not (password and password.strip()):
            raise VaultStoreError("login card requires a non-empty password")
        if kind in ("api_token", "oauth") and not (token_key and token_key.strip()):
            raise VaultStoreError(f"{kind} card requires a non-empty token_key")

        cid = card_id or _new_id("card")
        now = _utc_now_iso()
        kv = self.cipher.key_version
        row = CredentialCardRow(
            meta=CredentialCardMeta(
                card_id=cid,
                name=clean_name,
                kind=kind,
                origin_patterns=patterns,
                header_template=validated_header,
                has_username=bool(username),
                has_password=bool(password),
                has_token=bool(token_key),
                has_totp=bool(totp_secret),
                key_version=kv,
                created_at=now,
                updated_at=now,
            ),
            username_enc=self._enc_opt(username, cid, "username", kv),
            password_enc=self._enc_opt(password, cid, "password", kv),
            token_key_enc=self._enc_opt(token_key, cid, "token_key", kv),
            totp_secret_enc=self._enc_opt(totp_secret, cid, "totp_secret", kv),
        )
        self.repo.insert_card(row)
        return row.meta

    def update_card(
        self,
        card_id: str,
        *,
        name: str | None = None,
        origin_patterns: Iterable[str] | None = None,
        username: str | None = None,
        password: str | None = None,
        token_key: str | None = None,
        totp_secret: str | None = None,
        header_template: str | None = None,
    ) -> CredentialCardMeta | None:
        existing = self.repo.get_card(card_id)
        if existing is None:
            return None
        old_meta = existing.meta
        new_name = old_meta.name if name is None else name.strip()
        if not new_name:
            raise VaultStoreError("card name must not be empty")
        new_patterns = (
            old_meta.origin_patterns
            if origin_patterns is None
            else tuple(validate_origin_patterns(origin_patterns))
        )
        new_header = (
            old_meta.header_template
            if header_template is None
            else validate_header_template(header_template, kind=old_meta.kind)
        )
        kv = old_meta.key_version
        u_enc = existing.username_enc if username is None else self._enc_opt(username, card_id, "username", kv)
        p_enc = existing.password_enc if password is None else self._enc_opt(password, card_id, "password", kv)
        t_enc = existing.token_key_enc if token_key is None else self._enc_opt(token_key, card_id, "token_key", kv)
        o_enc = existing.totp_secret_enc if totp_secret is None else self._enc_opt(totp_secret, card_id, "totp_secret", kv)
        if old_meta.kind == "login" and p_enc is None:
            raise VaultStoreError("login card requires a non-empty password")
        if old_meta.kind in ("api_token", "oauth") and t_enc is None:
            raise VaultStoreError(f"{old_meta.kind} card requires a non-empty token_key")
        now = _utc_now_iso()
        updated_meta = CredentialCardMeta(
            card_id=card_id,
            name=new_name,
            kind=old_meta.kind,
            origin_patterns=new_patterns,
            header_template=new_header,
            has_username=u_enc is not None,
            has_password=p_enc is not None,
            has_token=t_enc is not None,
            has_totp=o_enc is not None,
            key_version=kv,
            created_at=old_meta.created_at,
            updated_at=now,
        )
        updated_row = CredentialCardRow(
            meta=updated_meta,
            username_enc=u_enc,
            password_enc=p_enc,
            token_key_enc=t_enc,
            totp_secret_enc=o_enc,
        )
        return updated_meta if self.repo.update_card(updated_row) else None

    def delete_card(self, card_id: str) -> bool:
        return self.repo.delete_card(card_id)

    def get_card_meta(self, card_id: str) -> CredentialCardMeta | None:
        row = self.repo.get_card(card_id)
        return row.meta if row is not None else None

    def list_card_metas(self) -> list[CredentialCardMeta]:
        return [row.meta for row in self.repo.list_cards()]

    def decrypt_secret_fields(self, card_id: str) -> dict[str, str]:
        """Decrypt secret fields for privileged server-side execution ONLY after approval."""
        row = self.repo.get_card(card_id)
        if row is None:
            raise VaultStoreError(f"unknown credential card: {card_id}")
        kv = row.meta.key_version
        out: dict[str, str] = {}
        for field_name, blob in (
            ("username", row.username_enc),
            ("password", row.password_enc),
            ("token_key", row.token_key_enc),
            ("totp_secret", row.totp_secret_enc),
        ):
            if blob is not None:
                out[field_name] = self.cipher.decrypt_field(
                    blob, card_id=card_id, field_name=field_name, key_version=kv
                )
        return out

    def resolve_origin_bound_handle(self, handle_suffix: str) -> tuple[CredentialCardMeta, str] | None:
        """Server-side reverse lookup mapping an opaque `<card_id>__<hash>` handle to `(card, exact_origin)`."""
        if "__" not in handle_suffix:
            return None
        card_id = handle_suffix.rsplit("__", 1)[0]
        row = self.repo.get_card(card_id)
        if row is None or row.meta.kind != "login":
            return None
        for pattern in row.meta.origin_patterns:
            if origin_handle_token(card_id, pattern) == handle_suffix:
                return row.meta, normalize_origin_pattern(pattern)
        return None

    def find_active_grant(self, card_id: str, origin: str, action: str) -> CredentialGrant | None:
        norm_origin = normalize_origin_pattern(origin)
        return self.repo.find_active_grant(card_id, norm_origin, action)

    def grant_permanent(
        self, *, card_id: str, origin: str, action: str, created_by: str = "owner"
    ) -> CredentialGrant:
        norm_origin = normalize_origin_pattern(origin)
        return self.repo.create_permanent_grant(
            grant_id=_new_id("grant"),
            card_id=card_id,
            origin=norm_origin,
            action=action,
            created_by=created_by,
            created_at=_utc_now_iso(),
        )

    def grant_permanent_with_audit(
        self,
        *,
        card_id: str,
        origin: str,
        action: str,
        created_by: str = "owner",
        decision: str = "permanent",
        outcome: str = "approved_permanent",
        latency_ms: int = 0,
        cell_id: str | None = None,
    ) -> tuple[CredentialGrant, VaultAuditEntry]:
        """Atomically persist a permanent grant and its audit entry in one DB transaction."""
        norm_origin = normalize_origin_pattern(origin)
        now = _utc_now_iso()
        entry = VaultAuditEntry(
            audit_id=_new_id("audit"),
            card_id=card_id,
            origin=norm_origin,
            action=action,
            cell_id=cell_id,
            decision=decision,
            outcome=outcome,
            latency_ms=max(0, int(latency_ms)),
            created_at=now,
        )
        grant = self.repo.create_permanent_grant_with_audit(
            grant_id=_new_id("grant"),
            card_id=card_id,
            origin=norm_origin,
            action=action,
            created_by=created_by,
            created_at=now,
            audit_entry=entry,
        )
        return grant, entry

    def list_grants(self, *, include_revoked: bool = False) -> list[CredentialGrant]:
        return self.repo.list_grants(include_revoked=include_revoked)

    def revoke_grant(self, grant_id: str) -> bool:
        return self.repo.revoke_grant(grant_id, _utc_now_iso())

    def record_audit(
        self,
        *,
        card_id: str,
        origin: str,
        action: str,
        decision: str,
        outcome: str,
        latency_ms: int = 0,
        cell_id: str | None = None,
    ) -> VaultAuditEntry:
        entry = VaultAuditEntry(
            audit_id=_new_id("audit"),
            card_id=card_id,
            origin=origin,
            action=action,
            cell_id=cell_id,
            decision=decision,
            outcome=outcome,
            latency_ms=max(0, int(latency_ms)),
            created_at=_utc_now_iso(),
        )
        self.repo.insert_audit(entry)
        return entry

    def list_audits(self, *, limit: int = 100) -> list[VaultAuditEntry]:
        return self.repo.list_audits(limit=limit)

    def _enc_opt(
        self, value: str | None, card_id: str, field_name: str, key_version: int
    ) -> bytes | None:
        if value is None or value == "":
            return None
        return self.cipher.encrypt_field(
            value, card_id=card_id, field_name=field_name, key_version=key_version
        )
