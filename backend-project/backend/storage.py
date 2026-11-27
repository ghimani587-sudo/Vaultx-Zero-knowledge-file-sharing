"""Ciphertext blob storage on local disk.

Blobs live in UPLOAD_DIR under random names and are never served statically.
"""
from __future__ import annotations

import logging
import os
import re
import secrets
import time
from pathlib import Path

log = logging.getLogger("vaultx.storage")

_STORED_NAME_RE = re.compile(r"^[0-9a-f]{32}\.bin$")
_CHUNK = 64 * 1024


class StorageError(Exception):
    pass


class PayloadTooLarge(StorageError):
    pass


class PayloadTooSmall(StorageError):
    pass


def init_storage(upload_dir: Path) -> None:
    Path(upload_dir).mkdir(parents=True, exist_ok=True)


def new_stored_filename() -> str:
    return secrets.token_hex(16) + ".bin"


def resolve_blob_path(upload_dir: Path, stored_filename: str) -> Path:
    """Map a stored filename to a path, refusing anything outside UPLOAD_DIR."""
    if not isinstance(stored_filename, str) or not _STORED_NAME_RE.fullmatch(stored_filename):
        raise StorageError("invalid stored filename")
    root = Path(upload_dir).resolve()
    path = (root / stored_filename).resolve()
    if path.parent != root:
        raise StorageError("path escapes upload directory")
    return path


def save_stream(upload_dir: Path, stream, max_bytes: int, min_bytes: int):
    """Copy `stream` to a new random blob, enforcing size limits while reading.

    Returns (stored_filename, size_in_bytes). Partial files are always cleaned up.
    """
    stored = new_stored_filename()
    final_path = resolve_blob_path(upload_dir, stored)
    tmp_path = Path(upload_dir).resolve() / (".tmp-" + secrets.token_hex(8))
    size = 0
    try:
        with open(tmp_path, "wb") as out:
            while True:
                chunk = stream.read(_CHUNK)
                if not chunk:
                    break
                size += len(chunk)
                if size > max_bytes:
                    raise PayloadTooLarge()
                out.write(chunk)
        if size < min_bytes:
            raise PayloadTooSmall()
        try:
            os.chmod(tmp_path, 0o600)  # best effort; limited effect on Windows
        except OSError:
            pass
        os.replace(tmp_path, final_path)
        return stored, size
    except BaseException:
        _unlink_quietly(tmp_path)
        raise


def open_blob(upload_dir: Path, stored_filename: str):
    path = resolve_blob_path(upload_dir, stored_filename)
    try:
        return open(path, "rb")
    except OSError as exc:
        raise StorageError("blob unavailable") from exc


def delete_blob(upload_dir: Path, stored_filename: str) -> bool:
    """True if the blob is gone afterwards. False if it could not be removed
    (e.g. still open for download on Windows) so the caller can retry later."""
    try:
        path = resolve_blob_path(upload_dir, stored_filename)
        path.unlink()
        return True
    except FileNotFoundError:
        return True
    except (OSError, StorageError):
        log.warning("Could not delete a blob; will retry later")
        return False


def cleanup_stale_temp_files(upload_dir: Path, max_age_seconds: int = 3600) -> None:
    cutoff = time.time() - max_age_seconds
    for p in Path(upload_dir).glob(".tmp-*"):
        try:
            if p.stat().st_mtime < cutoff:
                p.unlink()
        except OSError:
            pass


def _unlink_quietly(path: Path) -> None:
    try:
        path.unlink()
    except OSError:
        pass
