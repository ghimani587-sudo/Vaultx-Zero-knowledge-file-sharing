"""Validation, token handling and access-policy helpers.

Nothing here inspects or verifies encryption. The backend only checks that
inputs are well-formed and enforces storage/access policy.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import math
import re
import secrets

EXPIRY_MS = {
    "1h": 60 * 60 * 1000,
    "1d": 24 * 60 * 60 * 1000,
    "7d": 7 * 24 * 60 * 60 * 1000,
}

SHARE_ID_BYTES = 16  # 128 bits -> 22 URL-safe characters
SHARE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")
_MAX_DOWNLOADS_RE = re.compile(r"^[0-9]{1,6}$")
_OPAQUE_NAME_RE = re.compile(r"^[A-Za-z0-9+/=_.:-]{1,1024}$")
GCM_IV_BYTES = 12

# Field names that would indicate a client is trying to send key material,
# passwords, or client-side key-wrapping parameters.
FORBIDDEN_FIELDS = {
    "key", "encryption_key", "encryptionkey", "raw_key", "rawkey",
    "aes_key", "aeskey", "content_key", "contentkey", "private_key", "privatekey",
    "secret",
    "password", "passphrase", "link_password", "linkpassword",
    "password_hash", "passwordhash",
    "salt", "wrapiv", "wrap_iv", "wrappingiv", "wrapping_iv",
    "wrapped_key", "wrappedkey", "wrapping_key", "wrappingkey",
    "key_fragment", "keyfragment", "pbkdf2", "iterations",
}


class ApiError(Exception):
    def __init__(self, code: str, message: str, status: int = 400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


# ---------- Token generation (secrets module only) ----------

def new_share_id() -> str:
    return secrets.token_urlsafe(SHARE_ID_BYTES)


def new_owner_token() -> str:
    return secrets.token_urlsafe(32)


def hash_owner_token(token: str) -> str:
    # The token is 256 bits of randomness, so a fast hash is appropriate here.
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def verify_owner_token(token: str, stored_hash: str) -> bool:
    return hmac.compare_digest(hash_owner_token(token), stored_hash)


def extract_bearer_token(header_value):
    if not header_value:
        return None
    parts = header_value.split(None, 1)
    if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1].strip():
        return parts[1].strip()
    return None


# ---------- Input validation ----------

def validate_share_id(share_id) -> str:
    # Malformed IDs are treated as "not found" so we leak nothing about format rules.
    if not isinstance(share_id, str) or not SHARE_ID_RE.fullmatch(share_id):
        raise ApiError("LINK_NOT_FOUND", "This link does not exist", 404)
    return share_id


def parse_iv(value) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ApiError("INVALID_IV", "iv is required (base64-encoded AES-GCM IV)", 400)
    value = value.strip()
    if len(value) > 64:
        raise ApiError("INVALID_IV", "iv is too long", 400)
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise ApiError("INVALID_IV", "iv must be valid base64", 400)
    if len(raw) != GCM_IV_BYTES:
        raise ApiError("INVALID_IV", f"iv must decode to exactly {GCM_IV_BYTES} bytes", 400)
    return base64.b64encode(raw).decode("ascii")


def resolve_expiry(choice, expires_at_ms, now_ms: int, tolerance_ms: int):
    """Return (choice, expires_at_ms) computed from the SERVER clock."""
    if choice is not None and str(choice).strip() != "":
        c = str(choice).strip()
        if c not in EXPIRY_MS:
            raise ApiError("INVALID_EXPIRY", "expiry must be one of: 1h, 1d, 7d", 400)
        return c, now_ms + EXPIRY_MS[c]

    if expires_at_ms is None:
        raise ApiError("INVALID_EXPIRY", "expiry is required (1h, 1d or 7d)", 400)
    if isinstance(expires_at_ms, bool) or not isinstance(expires_at_ms, (int, float)) \
            or not math.isfinite(expires_at_ms):
        raise ApiError("INVALID_EXPIRY", "expiresAt must be a millisecond timestamp", 400)
    delta = expires_at_ms - now_ms
    best = min(EXPIRY_MS, key=lambda k: abs(delta - EXPIRY_MS[k]))
    if abs(delta - EXPIRY_MS[best]) > tolerance_ms:
        raise ApiError("INVALID_EXPIRY", "expiry must be 1h, 1d or 7d from now", 400)
    return best, now_ms + EXPIRY_MS[best]


def parse_max_downloads(value, limit: int):
    if value is None:
        return None
    if isinstance(value, bool):
        raise ApiError("INVALID_MAX_DOWNLOADS", "max_downloads must be an integer", 400)
    if isinstance(value, int):
        n = value
    elif isinstance(value, str):
        s = value.strip()
        if s == "":
            return None
        if not _MAX_DOWNLOADS_RE.fullmatch(s):
            raise ApiError("INVALID_MAX_DOWNLOADS", "max_downloads must be a positive integer", 400)
        n = int(s)
    else:
        raise ApiError("INVALID_MAX_DOWNLOADS", "max_downloads must be an integer", 400)
    if n < 1 or n > limit:
        raise ApiError("INVALID_MAX_DOWNLOADS", f"max_downloads must be between 1 and {limit}", 400)
    return n


def parse_opaque_name(value):
    """Optional client-encrypted filename. Stored verbatim; the server cannot read it."""
    if value is None or value == "":
        return None
    if not isinstance(value, str) or not _OPAQUE_NAME_RE.fullmatch(value):
        raise ApiError("INVALID_ENCRYPTED_FILENAME",
                       "encrypted_filename must be an opaque base64-style string (max 1024 chars)", 400)
    return value


def parse_metadata_field(raw):
    """Parse the optional `metadata` JSON form field sent by the React adapter."""
    if raw is None or raw == "":
        return {}
    if len(raw) > 4096:
        raise ApiError("INVALID_METADATA", "metadata is too large", 400)
    try:
        meta = json.loads(raw)
    except ValueError:
        raise ApiError("INVALID_METADATA", "metadata must be valid JSON", 400)
    if not isinstance(meta, dict):
        raise ApiError("INVALID_METADATA", "metadata must be a JSON object", 400)
    return meta


def parse_self_destruct(form_value, meta_value) -> bool:
    """Parse optional self_destruct flag from form data or metadata JSON."""
    raw = form_value if form_value is not None else meta_value
    if raw is None:
        return False
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        s = raw.strip().lower()
        if s == "":
            return False
        if s in {"1", "true", "yes", "on"}:
            return True
        if s in {"0", "false", "no", "off"}:
            return False
    raise ApiError("INVALID_SELF_DESTRUCT", "self_destruct must be a boolean", 400)


def _collect_nested_keys(obj) -> set[str]:
    keys: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            keys.add(str(k).lower())
            keys.update(_collect_nested_keys(v))
    elif isinstance(obj, list):
        for item in obj:
            keys.update(_collect_nested_keys(item))
    return keys


def reject_key_material(form_keys, file_keys, meta: dict) -> None:
    """Tripwire: the backend must never receive encryption keys, passwords, or wrapping data."""
    names = {str(k).lower() for k in list(form_keys) + list(file_keys)}
    names.update(_collect_nested_keys(meta))
    if names & FORBIDDEN_FIELDS:
        raise ApiError("KEY_NOT_ACCEPTED",
                       "Encryption keys, passwords, and wrapping parameters must never be sent to the server.", 400)


# ---------- Access policy ----------

def compute_status(row, now_ms: int) -> str:
    """Precedence matches the frontend: revoked > expired > exhausted > active."""
    if row["is_revoked"]:
        return "revoked"
    if row["expires_at"] <= now_ms:
        return "expired"
    if row["max_downloads"] is not None and row["download_count"] >= row["max_downloads"]:
        return "exhausted"
    return "active"
