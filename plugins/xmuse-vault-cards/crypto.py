"""AES-256-GCM field encryption, 0600 master-key guard, and strict Origin validation."""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import os
import secrets
import struct
import time
from pathlib import Path
from typing import Iterable
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MASTER_KEY_BYTES = 32
NONCE_BYTES = 12
DEFAULT_KEY_VERSION = 1

_DEFAULT_PORTS = {"http": 80, "https": 443}


class VaultCryptoError(ValueError):
    """Raised when master key permissions, format, or AES-GCM authentication fail."""


class OriginValidationError(ValueError):
    """Raised when an origin pattern or target URL violates strict Origin rules."""


def _parse_master_key(raw: bytes) -> bytes:
    if len(raw) == MASTER_KEY_BYTES:
        return raw
    stripped = raw.strip()
    if len(stripped) == MASTER_KEY_BYTES * 2:
        try:
            decoded = bytes.fromhex(stripped.decode("ascii"))
            if len(decoded) == MASTER_KEY_BYTES:
                return decoded
        except (UnicodeDecodeError, ValueError):
            pass
    raise VaultCryptoError(
        "Vault master key must be 32 raw bytes or a 64-character hex string"
    )


def ensure_master_key(path: Path, *, auto_create: bool = True) -> bytes:
    """Load the 32-byte Vault master key enforcing strict 0600 permissions (Fail-Closed)."""
    key_path = Path(path).expanduser()
    if key_path.is_symlink():
        raise VaultCryptoError(f"Vault master key path must not be a symlink: {key_path}")

    if key_path.exists():
        st = key_path.stat()
        if not key_path.is_file():
            raise VaultCryptoError(f"Vault master key path is not a regular file: {key_path}")
        if st.st_mode & 0o077:
            raise VaultCryptoError(
                f"Vault master key {key_path} has overly permissive mode {oct(st.st_mode & 0o777)}; expected 0600"
            )
        return _parse_master_key(key_path.read_bytes())

    if not auto_create:
        raise VaultCryptoError(f"Vault master key missing at {key_path}")

    key_path.parent.mkdir(parents=True, exist_ok=True)
    key_bytes = secrets.token_bytes(MASTER_KEY_BYTES)
    tmp_path = key_path.with_suffix(".tmp")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(key_bytes.hex().encode("ascii") + b"\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, key_path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise
    return key_bytes


def _build_aad(card_id: str, field_name: str, key_version: int) -> bytes:
    if not card_id or not field_name or key_version < 1:
        raise VaultCryptoError("card_id, field_name, and key_version>=1 are required for AAD")
    return f"{card_id}|{field_name}|v{key_version}".encode("utf-8")


class VaultCipher:
    """AES-256-GCM authenticated cipher binding each field to `card_id|field_name|v{version}`."""

    def __init__(self, master_key: bytes, *, key_version: int = DEFAULT_KEY_VERSION) -> None:
        if len(master_key) != MASTER_KEY_BYTES:
            raise VaultCryptoError("master_key must be exactly 32 bytes")
        if key_version < 1:
            raise VaultCryptoError("key_version must be >= 1")
        self._aesgcm = AESGCM(master_key)
        self.key_version = key_version

    def encrypt_field(
        self,
        plaintext: str,
        *,
        card_id: str,
        field_name: str,
        key_version: int | None = None,
    ) -> bytes:
        version = key_version or self.key_version
        nonce = secrets.token_bytes(NONCE_BYTES)
        aad = _build_aad(card_id, field_name, version)
        ciphertext = self._aesgcm.encrypt(nonce, plaintext.encode("utf-8"), aad)
        return nonce + ciphertext

    def decrypt_field(
        self,
        blob: bytes,
        *,
        card_id: str,
        field_name: str,
        key_version: int | None = None,
    ) -> str:
        if not isinstance(blob, (bytes, bytearray, memoryview)):
            raise VaultCryptoError("ciphertext blob must be bytes")
        raw = bytes(blob)
        if len(raw) <= NONCE_BYTES + 16:
            raise VaultCryptoError("ciphertext blob is truncated")
        version = key_version or self.key_version
        nonce = raw[:NONCE_BYTES]
        ciphertext = raw[NONCE_BYTES:]
        aad = _build_aad(card_id, field_name, version)
        try:
            plain = self._aesgcm.decrypt(nonce, ciphertext, aad)
        except InvalidTag as exc:
            raise VaultCryptoError(
                f"AES-256-GCM authentication failed for {card_id}/{field_name}"
            ) from exc
        return plain.decode("utf-8")


def normalize_origin_pattern(pattern: str) -> str:
    """Validate and canonicalize an exact Origin or API base URL. Wildcards (`*`) are forbidden."""
    if not isinstance(pattern, str):
        raise OriginValidationError("origin pattern must be a string")
    raw = pattern.strip()
    if not raw:
        raise OriginValidationError("origin pattern must not be empty")
    if "*" in raw:
        raise OriginValidationError("wildcard '*' is forbidden in origin_patterns")
    if any(ch in raw for ch in ("\r", "\n", "\t", " ")):
        raise OriginValidationError("origin pattern must not contain whitespace or control chars")

    parts = urlsplit(raw)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise OriginValidationError(f"unsupported scheme {parts.scheme!r}; use http or https")
    if parts.username or parts.password or "@" in parts.netloc:
        raise OriginValidationError("userinfo is forbidden in origin_patterns")
    if parts.query or parts.fragment:
        raise OriginValidationError("query and fragment are forbidden in origin_patterns")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise OriginValidationError("origin pattern requires a valid hostname")
    try:
        port = parts.port
    except ValueError as exc:
        raise OriginValidationError("invalid port in origin pattern") from exc

    host_fmt = f"[{host}]" if ":" in host else host
    default_port = _DEFAULT_PORTS[scheme]
    port_suffix = f":{port}" if port is not None and port != default_port else ""

    path = parts.path or ""
    if ".." in path.split("/"):
        raise OriginValidationError("path traversal '..' is forbidden in origin_patterns")
    normalized_path = path.rstrip("/")
    return f"{scheme}://{host_fmt}{port_suffix}{normalized_path}"


def validate_origin_patterns(patterns: Iterable[str]) -> list[str]:
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in patterns:
        norm = normalize_origin_pattern(item)
        if norm not in seen:
            seen.add(norm)
            cleaned.append(norm)
    if not cleaned:
        raise OriginValidationError("origin_patterns must contain at least one valid origin")
    return cleaned


def extract_origin(url: str) -> str:
    """Return canonical `scheme://host[:non-default-port]` for a target URL."""
    parts = urlsplit((url or "").strip())
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not parts.hostname:
        raise OriginValidationError(f"invalid target URL: {url!r}")
    if parts.username or parts.password or "@" in parts.netloc:
        raise OriginValidationError("userinfo is forbidden in target URL")
    host = parts.hostname.lower().rstrip(".")
    try:
        port = parts.port
    except ValueError as exc:
        raise OriginValidationError("invalid port in target URL") from exc
    host_fmt = f"[{host}]" if ":" in host else host
    port_suffix = f":{port}" if port is not None and port != _DEFAULT_PORTS[scheme] else ""
    return f"{scheme}://{host_fmt}{port_suffix}"


def url_matches_origin_pattern(target_url: str, pattern: str) -> bool:
    """True when `target_url` matches the exact origin and optional API base path prefix."""
    try:
        norm_pat = normalize_origin_pattern(pattern)
        target_origin = extract_origin(target_url)
    except OriginValidationError:
        return False

    pat_parts = urlsplit(norm_pat)
    pat_origin = extract_origin(norm_pat)
    if target_origin != pat_origin:
        return False

    pat_path = pat_parts.path.rstrip("/")
    if not pat_path:
        return True
    target_path = (urlsplit(target_url.strip()).path or "/").rstrip("/") or "/"
    return target_path == pat_path or target_path.startswith(pat_path + "/")


def url_matches_any_pattern(target_url: str, patterns: Iterable[str]) -> bool:
    return any(url_matches_origin_pattern(target_url, pat) for pat in patterns)


def is_private_or_loopback_host(host: str) -> bool:
    """Check whether a literal hostname/IP targets loopback, link-local, or private space."""
    lowered = (host or "").strip().lower().rstrip(".")
    if not lowered or lowered in ("localhost", "localhost.localdomain") or lowered.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(lowered)
    except ValueError:
        return False
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def generate_totp_code(secret_b32: str, *, for_time: float | None = None, step_s: int = 30, digits: int = 6) -> str:
    """RFC 6238 SHA-1 TOTP generator using stdlib only (for login cards with totp_secret_enc)."""
    normalized = "".join(secret_b32.strip().upper().split())
    pad = (-len(normalized)) % 8
    key = base64.b32decode(normalized + ("=" * pad), casefold=True)
    counter = int((time.time() if for_time is None else for_time) // step_s)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10**digits)).zfill(digits)


def origin_handle_token(card_id: str, origin_pattern: str) -> str:
    """Deterministic opaque handle suffix binding one LoginBackend handle to one exact origin."""
    norm = normalize_origin_pattern(origin_pattern)
    digest = hashlib.sha256(f"{card_id}|{norm}".encode("utf-8")).hexdigest()[:12]
    return f"{card_id}__{digest}"
