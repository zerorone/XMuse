"""Dual-layer Vault secret redaction (Hermes vault registry + local exact/encoded variants)."""

from __future__ import annotations

import base64
import threading
import urllib.parse
from collections import OrderedDict

REDACTED_VAULT_VALUE = "«redacted-vault-secret»"
_MAX_TRACKED_SECRETS = 128


class VaultRedactor:
    """Tracks exact vault secrets in memory and scrubs plain, URL-encoded, and Base64 echoes."""

    def __init__(self, *, max_entries: int = _MAX_TRACKED_SECRETS) -> None:
        self._lock = threading.Lock()
        self._max_entries = max(16, max_entries)
        self._values: OrderedDict[str, None] = OrderedDict()

    def register(self, value: str | None) -> None:
        if not isinstance(value, str):
            return
        raw = value
        if not raw:
            return
        variants = _expand_secret_variants(raw)
        with self._lock:
            for item in variants:
                self._values.pop(item, None)
                self._values[item] = None
            while len(self._values) > self._max_entries:
                self._values.popitem(last=False)

        # Mirror into Hermes built-in exact vault redaction registry when running inside Hermes.
        try:
            from agent.redact_vault_values import register_vault_redaction_value

            for item in variants:
                register_vault_redaction_value(item)
        except Exception:
            pass

    def clear(self) -> None:
        with self._lock:
            self._values.clear()
        try:
            from agent.redact_vault_values import clear_vault_redaction_values

            clear_vault_redaction_values()
        except Exception:
            pass

    def snapshot(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(sorted(self._values.keys(), key=len, reverse=True))

    def redact(self, text: str) -> str:
        if not isinstance(text, str) or not text:
            return text
        scrubbed = text
        # 1. Delegate to Hermes built-in exact vault redactor if active.
        try:
            from agent.redact_vault_values import redact_registered_vault_values

            scrubbed = redact_registered_vault_values(scrubbed)
        except Exception:
            pass

        # 2. Apply local longest-first exact replacement (covers non-Hermes and proxy paths).
        for secret in self.snapshot():
            if secret in scrubbed:
                scrubbed = scrubbed.replace(secret, REDACTED_VAULT_VALUE)
        return scrubbed


def _expand_secret_variants(raw: str) -> tuple[str, ...]:
    candidates: list[str] = [raw]
    stripped = raw.replace("\r", "").replace("\n", "")
    if stripped and stripped != raw:
        candidates.append(stripped)
    url_enc = urllib.parse.quote(stripped, safe="")
    if url_enc and url_enc != stripped:
        candidates.append(url_enc)
    b64_enc = base64.b64encode(stripped.encode("utf-8")).decode("ascii")
    if b64_enc and b64_enc != stripped and len(stripped) >= 4:
        candidates.append(b64_enc)
    # Preserve order, deduplicate.
    deduped: list[str] = []
    for item in candidates:
        if item not in deduped:
            deduped.append(item)
    return tuple(deduped)


_GLOBAL_REDACTOR = VaultRedactor()


def register_vault_secret(value: str | None) -> None:
    _GLOBAL_REDACTOR.register(value)


def clear_vault_secrets() -> None:
    _GLOBAL_REDACTOR.clear()


def redact_vault_secrets(text: str) -> str:
    return _GLOBAL_REDACTOR.redact(text)
