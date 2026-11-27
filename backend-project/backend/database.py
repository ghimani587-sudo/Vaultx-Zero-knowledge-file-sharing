"""SQLite access layer. All queries are parameterized."""
from __future__ import annotations

import sqlite3
from pathlib import Path

from flask import current_app, g

SCHEMA = """
CREATE TABLE IF NOT EXISTS files (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    share_id          TEXT    NOT NULL UNIQUE,
    stored_filename   TEXT    NOT NULL UNIQUE,
    -- Opaque, client-encrypted filename if the client sends one. NULL otherwise.
    -- The server never stores a readable original filename.
    original_filename TEXT,
    iv                TEXT    NOT NULL,
    file_size         INTEGER NOT NULL CHECK (file_size >= 0),
    created_at        INTEGER NOT NULL,            -- epoch milliseconds (UTC)
    expires_at        INTEGER NOT NULL,            -- epoch milliseconds (UTC)
    max_downloads     INTEGER CHECK (max_downloads IS NULL OR max_downloads > 0),
    download_count    INTEGER NOT NULL DEFAULT 0 CHECK (download_count >= 0),
    is_revoked        INTEGER NOT NULL DEFAULT 0 CHECK (is_revoked IN (0, 1)),
    password_hash     TEXT,                        -- reserved; see README
    owner_token_hash  TEXT    NOT NULL,            -- SHA-256 of the owner token
    blob_deleted      INTEGER NOT NULL DEFAULT 0 CHECK (blob_deleted IN (0, 1)),
    -- Defence in depth: the database itself refuses to exceed the limit.
    CHECK (max_downloads IS NULL OR download_count <= max_downloads)
);

CREATE TABLE IF NOT EXISTS access_logs (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    share_id  TEXT    NOT NULL,
    action    TEXT    NOT NULL,
    timestamp INTEGER NOT NULL,                    -- epoch milliseconds (UTC)
    status    TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_access_logs_share ON access_logs (share_id, id);
CREATE INDEX IF NOT EXISTS idx_files_expires ON files (expires_at);
"""


def connect(db_path: Path) -> sqlite3.Connection:
    # isolation_level=None -> autocommit; we open explicit transactions where needed.
    conn = sqlite3.connect(str(db_path), timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 10000")
    return conn


def init_db(db_path: Path) -> None:
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(SCHEMA)
    finally:
        conn.close()


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = connect(current_app.config["DATABASE_PATH"])
    return g.db


def close_db(_exc=None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_app(app) -> None:
    init_db(app.config["DATABASE_PATH"])
    app.teardown_appcontext(close_db)


# ---------- Queries ----------

def insert_file(db, *, share_id, stored_filename, original_filename, iv, file_size,
                created_at, expires_at, max_downloads, owner_token_hash) -> None:
    db.execute("BEGIN IMMEDIATE")
    try:
        db.execute(
            """INSERT INTO files
               (share_id, stored_filename, original_filename, iv, file_size, created_at,
                expires_at, max_downloads, owner_token_hash)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (share_id, stored_filename, original_filename, iv, file_size, created_at,
             expires_at, max_downloads, owner_token_hash),
        )
        db.execute(
            "INSERT INTO access_logs (share_id, action, timestamp, status) "
            "VALUES (?, 'upload', ?, 'success')",
            (share_id, created_at),
        )
        db.execute("COMMIT")
    except BaseException:
        db.execute("ROLLBACK")
        raise


def get_file(db, share_id: str):
    return db.execute("SELECT * FROM files WHERE share_id = ?", (share_id,)).fetchone()


def log_access(db, share_id: str, action: str, status: str, now_ms: int) -> None:
    db.execute(
        "INSERT INTO access_logs (share_id, action, timestamp, status) VALUES (?, ?, ?, ?)",
        (share_id, action, now_ms, status),
    )


def claim_download(db, share_id: str, now_ms: int, compute_status):
    """Atomically consume one download.

    The policy check and the increment happen in ONE UPDATE statement inside an
    IMMEDIATE transaction, so concurrent requests cannot exceed max_downloads.
    Returns (claimed: bool, row_after, status_for_log).
    """
    db.execute("BEGIN IMMEDIATE")
    try:
        cur = db.execute(
            """UPDATE files
                  SET download_count = download_count + 1
                WHERE share_id = ?
                  AND is_revoked = 0
                  AND expires_at > ?
                  AND (max_downloads IS NULL OR download_count < max_downloads)""",
            (share_id, now_ms),
        )
        claimed = cur.rowcount == 1
        row = get_file(db, share_id)
        status = "success" if claimed else (compute_status(row, now_ms) if row else "not_found")
        if row is not None:
            log_access(db, share_id, "download", status, now_ms)
        db.execute("COMMIT")
        return claimed, row, status
    except BaseException:
        db.execute("ROLLBACK")
        raise


def revoke_file(db, share_id: str, now_ms: int) -> bool:
    """Returns True if this call performed the revocation (False if already revoked)."""
    db.execute("BEGIN IMMEDIATE")
    try:
        cur = db.execute(
            "UPDATE files SET is_revoked = 1 WHERE share_id = ? AND is_revoked = 0", (share_id,)
        )
        changed = cur.rowcount == 1
        if changed:
            log_access(db, share_id, "revoke", "success", now_ms)
        db.execute("COMMIT")
        return changed
    except BaseException:
        db.execute("ROLLBACK")
        raise


def get_activity(db, share_id: str, limit: int):
    return db.execute(
        """SELECT action, status, timestamp FROM (
               SELECT id, action, status, timestamp FROM access_logs
                WHERE share_id = ? ORDER BY id DESC LIMIT ?
           ) ORDER BY id ASC""",
        (share_id, limit),
    ).fetchall()


def unservable_with_blobs(db, now_ms: int, limit: int):
    return db.execute(
        """SELECT share_id, stored_filename FROM files
            WHERE blob_deleted = 0
              AND (is_revoked = 1
                   OR expires_at <= ?
                   OR (max_downloads IS NOT NULL AND download_count >= max_downloads))
            LIMIT ?""",
        (now_ms, limit),
    ).fetchall()


def mark_blob_deleted(db, share_id: str) -> None:
    db.execute("UPDATE files SET blob_deleted = 1 WHERE share_id = ?", (share_id,))
