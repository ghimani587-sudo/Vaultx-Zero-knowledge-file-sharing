"""Central configuration for the VaultX backend.

Every value can be overridden with an environment variable, so the same code
runs on a laptop, behind a reverse proxy, or on a Windows server.
"""
import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise RuntimeError(f"{name} must be an integer, got {raw!r}") from exc


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_list(name: str, default: list) -> list:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return [item.strip() for item in raw.split(",") if item.strip()]


class Config:
    # --- Storage (keep UPLOAD_DIR outside any publicly served directory) ---
    UPLOAD_DIR = Path(os.environ.get("VAULTX_UPLOAD_DIR", PROJECT_ROOT / "uploads")).resolve()
    DATABASE_PATH = Path(
        os.environ.get("VAULTX_DB_PATH", PROJECT_ROOT / "data" / "vaultx.db")
    ).resolve()

    # --- Size limits ---
    # The frontend limits the *plaintext* file to 25 MB. AES-GCM adds a 16-byte
    # tag, so ciphertext is plaintext + 16 bytes. We allow 1 KB of headroom.
    MAX_PLAINTEXT_BYTES = 25 * 1024 * 1024
    ENCRYPTION_OVERHEAD_BYTES = 1024
    MAX_CIPHERTEXT_BYTES = MAX_PLAINTEXT_BYTES + ENCRYPTION_OVERHEAD_BYTES
    # An AES-GCM ciphertext is never shorter than its 16-byte tag.
    MIN_CIPHERTEXT_BYTES = 16
    MULTIPART_OVERHEAD_BYTES = 64 * 1024

    # --- Link policy ---
    MAX_DOWNLOADS_LIMIT = _env_int("VAULTX_MAX_DOWNLOADS_LIMIT", 1000)
    # If a client sends an absolute expiresAt instead of "1h"/"1d"/"7d", it must
    # be within this many ms of one of the allowed durations (clock-skew slack).
    EXPIRY_TOLERANCE_MS = _env_int("VAULTX_EXPIRY_TOLERANCE_MS", 10 * 60 * 1000)

    # --- CORS: comma-separated list of exact frontend origins ---
    CORS_ORIGINS = _env_list(
        "VAULTX_CORS_ORIGINS",
        ["http://localhost:5173", "http://localhost:8080", "http://localhost:3000"],
    )

    # --- HTTPS / deployment ---
    TRUST_PROXY = _env_bool("VAULTX_TRUST_PROXY", False)  # set when behind nginx/Caddy
    REQUIRE_HTTPS = _env_bool("VAULTX_REQUIRE_HTTPS", False)
    ENABLE_HSTS = _env_bool("VAULTX_ENABLE_HSTS", False)  # only enable once HTTPS works
    SSL_CERT = os.environ.get("VAULTX_SSL_CERT")  # optional: local HTTPS for dev server
    SSL_KEY = os.environ.get("VAULTX_SSL_KEY")

    # --- Server ---
    HOST = os.environ.get("VAULTX_HOST", "127.0.0.1")
    PORT = _env_int("VAULTX_PORT", 5000)
    DEBUG = _env_bool("VAULTX_DEBUG", False)
    # Werkzeug's access log prints request paths, which contain share IDs.
    LOG_REQUESTS = _env_bool("VAULTX_LOG_REQUESTS", False)
