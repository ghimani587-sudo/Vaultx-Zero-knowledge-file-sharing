"""VaultX backend: stores ciphertext and enforces access policy.

The server never sees plaintext or encryption keys, and it does not (and cannot)
verify that uploaded bytes are really AES-GCM output. It stores opaque bytes,
and enforces expiry, revocation and download limits on them.
"""
from __future__ import annotations

import logging
import sys
import time
from datetime import datetime, timezone

from flask import Flask, g, jsonify, request, send_file
from flask_cors import CORS
from werkzeug.exceptions import HTTPException, RequestEntityTooLarge
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.wsgi import ClosingIterator

import database
import security
import storage
from config import Config
from security import ApiError

log = logging.getLogger("vaultx")

STATUS_ERRORS = {
    "expired": ("LINK_EXPIRED", "This link has expired", 410),
    "revoked": ("LINK_REVOKED", "This link has been revoked by its owner", 410),
    "exhausted": ("DOWNLOAD_LIMIT_REACHED", "This link has reached its download limit", 410),
}


def _now_ms() -> int:
    return int(time.time() * 1000)


def _iso(ms: int) -> str:
    return (datetime.fromtimestamp(ms / 1000, tz=timezone.utc)
            .isoformat(timespec="seconds").replace("+00:00", "Z"))


def success(data=None, message="Operation successful", status=200):
    return jsonify({"success": True, "data": data if data is not None else {},
                    "message": message}), status


def _short(share_id: str) -> str:
    return share_id[:6] + "..."  # never log full share IDs


def create_app(overrides: dict | None = None) -> Flask:
    app = Flask(__name__, static_folder=None)  # no static dir -> nothing served publicly
    app.config.from_object(Config)
    if overrides:
        app.config.update(overrides)
    app.config["MAX_CONTENT_LENGTH"] = (
        app.config["MAX_CIPHERTEXT_BYTES"] + app.config["MULTIPART_OVERHEAD_BYTES"]
    )

    if not app.config["LOG_REQUESTS"]:
        logging.getLogger("werkzeug").setLevel(logging.WARNING)

    if app.config["TRUST_PROXY"]:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    origins = app.config["CORS_ORIGINS"]
    if "*" in origins:
        log.warning("CORS_ORIGINS contains '*'. Restrict it to your frontend origin.")
    CORS(
        app,
        resources={r"/api/*": {
            "origins": origins,
            "methods": ["GET", "POST", "OPTIONS"],
            "allow_headers": ["Content-Type", "Authorization"],
            "expose_headers": ["X-VaultX-IV", "Content-Disposition", "Content-Length"],
            "max_age": 600,
        }},
        supports_credentials=False,
    )

    storage.init_storage(app.config["UPLOAD_DIR"])
    storage.cleanup_stale_temp_files(app.config["UPLOAD_DIR"])
    database.init_app(app)

    # ---------------- hooks ----------------

    @app.before_request
    def enforce_https():
        if app.config["REQUIRE_HTTPS"] and not request.is_secure:
            raise ApiError("HTTPS_REQUIRED", "This service must be accessed over HTTPS", 426)

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        if app.config["ENABLE_HSTS"]:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return resp

    # ---------------- error handling ----------------

    @app.errorhandler(ApiError)
    def handle_api_error(err: ApiError):
        return jsonify({"success": False, "error": err.code, "message": err.message}), err.status

    @app.errorhandler(RequestEntityTooLarge)
    def handle_too_large(_err):
        return jsonify({"success": False, "error": "FILE_TOO_LARGE",
                        "message": "The encrypted file exceeds the upload size limit"}), 413

    @app.errorhandler(HTTPException)
    def handle_http(err: HTTPException):
        code = {404: "NOT_FOUND", 405: "METHOD_NOT_ALLOWED", 400: "BAD_REQUEST"}.get(
            err.code, "HTTP_ERROR")
        return jsonify({"success": False, "error": code,
                        "message": err.description or err.name}), err.code

    @app.errorhandler(Exception)
    def handle_unexpected(err: Exception):
        log.error("Unhandled %s", type(err).__name__, exc_info=True)
        return jsonify({"success": False, "error": "INTERNAL_ERROR",
                        "message": "Something went wrong on the server"}), 500

    # ---------------- helpers ----------------

    def load_link(share_id: str):
        security.validate_share_id(share_id)
        row = database.get_file(database.get_db(), share_id)
        if row is None:
            raise ApiError("LINK_NOT_FOUND", "This link does not exist", 404)
        return row

    def require_owner(row):
        token = security.extract_bearer_token(request.headers.get("Authorization"))
        if not token:
            raise ApiError("OWNER_TOKEN_REQUIRED",
                           "This action requires the owner token (Authorization: Bearer <token>)", 401)
        if not security.verify_owner_token(token, row["owner_token_hash"]):
            raise ApiError("INVALID_OWNER_TOKEN", "The owner token is not valid for this link", 403)

    def link_view(row, now_ms: int) -> dict:
        status = security.compute_status(row, now_ms)
        max_dl = row["max_downloads"]
        return {
            "share_id": row["share_id"],
            "status": status,
            "file_size": row["file_size"],
            "created_at": _iso(row["created_at"]),
            "created_at_ms": row["created_at"],
            "expires_at": _iso(row["expires_at"]),
            "expires_at_ms": row["expires_at"],
            "max_downloads": max_dl,
            "download_count": row["download_count"],
            "remaining_downloads": None if max_dl is None else max(0, max_dl - row["download_count"]),
        }

    def purge_unservable(limit: int = 25) -> int:
        """Delete ciphertext for links that can never be served again."""
        db = database.get_db()
        removed = 0
        for r in database.unservable_with_blobs(db, _now_ms(), limit):
            if storage.delete_blob(app.config["UPLOAD_DIR"], r["stored_filename"]):
                database.mark_blob_deleted(db, r["share_id"])
                removed += 1
        return removed

    app.purge_unservable = purge_unservable  # exposed for the CLI / tests

    # ---------------- routes ----------------

    @app.get("/api/health")
    def health():
        return success({"service": "vaultx"}, "ok")

    @app.post("/api/upload")
    def upload():
        meta = security.parse_metadata_field(request.form.get("metadata"))
        security.reject_key_material(request.form.keys(), request.files.keys(), meta)

        iv = security.parse_iv(request.form.get("iv") or meta.get("iv"))
        now_ms = _now_ms()
        expiry_choice, expires_at = security.resolve_expiry(
            request.form.get("expiry"), meta.get("expiresAt"), now_ms,
            app.config["EXPIRY_TOLERANCE_MS"])
        raw_max = request.form.get("max_downloads")
        if raw_max is None:
            raw_max = meta.get("maxDownloads")
        max_downloads = security.parse_max_downloads(raw_max, app.config["MAX_DOWNLOADS_LIMIT"])
        raw_meta_sd = meta.get("selfDestruct") if "selfDestruct" in meta else meta.get("self_destruct")
        self_destruct = security.parse_self_destruct(request.form.get("self_destruct"), raw_meta_sd)
        if self_destruct:
            # Self-destructing files must never be downloadable more than once.
            max_downloads = 1
        # Plaintext fileName / mimeType from `metadata`, and the multipart filename,
        # are deliberately ignored. Only an opaque client-encrypted name is kept.
        enc_name = security.parse_opaque_name(
            request.form.get("encrypted_filename") or meta.get("encryptedFileName"))

        upload_file = request.files.get("file")
        if upload_file is None:
            raise ApiError("FILE_REQUIRED", "A 'file' field with the encrypted bytes is required", 400)

        try:
            stored_name, size = storage.save_stream(
                app.config["UPLOAD_DIR"], upload_file.stream,
                app.config["MAX_CIPHERTEXT_BYTES"], app.config["MIN_CIPHERTEXT_BYTES"])
        except storage.PayloadTooLarge:
            raise ApiError("FILE_TOO_LARGE", "The encrypted file exceeds the upload size limit", 413)
        except storage.PayloadTooSmall:
            raise ApiError("FILE_TOO_SMALL", "The encrypted file is too small to be valid ciphertext", 400)

        db = database.get_db()
        owner_token = security.new_owner_token()
        share_id = None
        for _ in range(3):  # a collision is astronomically unlikely; retry anyway
            candidate = security.new_share_id()
            try:
                database.insert_file(
                    db, share_id=candidate, stored_filename=stored_name,
                    original_filename=enc_name, iv=iv, file_size=size, created_at=now_ms,
                    expires_at=expires_at, max_downloads=max_downloads,
                    owner_token_hash=security.hash_owner_token(owner_token))
                share_id = candidate
                break
            except Exception as exc:
                if type(exc).__name__ != "IntegrityError":
                    storage.delete_blob(app.config["UPLOAD_DIR"], stored_name)
                    raise
        if share_id is None:
            storage.delete_blob(app.config["UPLOAD_DIR"], stored_name)
            raise ApiError("INTERNAL_ERROR", "Could not allocate a share ID", 500)

        log.info("Stored upload %s (%d bytes)", _short(share_id), size)
        try:
            purge_unservable()
        except Exception:  # housekeeping must never fail an upload
            log.warning("Housekeeping failed", exc_info=True)

        return success({
            "share_id": share_id,
            "owner_token": owner_token,  # shown once; only its hash is stored
            "file_size": size,
            "expiry": expiry_choice,
            "expires_at": _iso(expires_at),
            "expires_at_ms": expires_at,
            "max_downloads": max_downloads,
            "self_destruct": self_destruct,
        }, "File uploaded", 201)

    @app.get("/api/files/<share_id>")
    def file_metadata(share_id):
        row = load_link(share_id)
        view = link_view(row, _now_ms())
        # The IV is only needed to decrypt, so only hand it out while downloadable.
        view["iv"] = row["iv"] if view["status"] == "active" else None
        view["encrypted_filename"] = row["original_filename"]
        return success(view, "File metadata retrieved")

    @app.get("/api/download/<share_id>")
    def download(share_id):
        row = load_link(share_id)
        db = database.get_db()
        now_ms = _now_ms()

        status = security.compute_status(row, now_ms)
        if status != "active":
            database.log_access(db, share_id, "download", status, now_ms)
            if status in {"expired", "exhausted"} and not row["blob_deleted"]:
                if storage.delete_blob(app.config["UPLOAD_DIR"], row["stored_filename"]):
                    database.mark_blob_deleted(db, share_id)
                else:
                    log.warning("Deferred cleanup for %s blob %s; purge will retry", status, _short(share_id))
            code, message, http = STATUS_ERRORS[status]
            raise ApiError(code, message, http)

        # Open the blob BEFORE consuming a download so a missing file never costs one.
        try:
            handle = storage.open_blob(app.config["UPLOAD_DIR"], row["stored_filename"])
        except storage.StorageError:
            log.error("Blob missing for %s", _short(share_id))
            raise ApiError("FILE_UNAVAILABLE", "The encrypted file is no longer available", 410)

        try:
            claimed, fresh, claim_status = database.claim_download(
                db, share_id, now_ms, security.compute_status)
        except BaseException:
            handle.close()
            raise
        if not claimed:
            handle.close()
            code, message, http = STATUS_ERRORS.get(
                claim_status, ("LINK_NOT_FOUND", "This link does not exist", 404))
            raise ApiError(code, message, http)

        # Range/conditional handling is off: a partial-content request must not be
        # a way to fetch the file in pieces for a single counted download.
        resp = send_file(
            handle,
            mimetype="application/octet-stream",
            as_attachment=True,
            download_name=f"vaultx-{share_id[:8]}.bin",  # not the user's filename
            conditional=False,
            etag=False,
            max_age=0,
        )
        resp.headers["X-VaultX-IV"] = row["iv"]
        resp.headers["Accept-Ranges"] = "none"

        if security.compute_status(fresh, now_ms) == "exhausted":
            stored_filename = fresh["stored_filename"]
            upload_dir = app.config["UPLOAD_DIR"]
            db_path = app.config["DATABASE_PATH"]

            def _cleanup_exhausted_blob() -> None:
                try:
                    handle.close()
                except OSError as exc:
                    log.warning("Failed closing file handle for %s: %s", _short(share_id), exc)
                if storage.delete_blob(upload_dir, stored_filename):
                    conn = database.connect(db_path)
                    try:
                        database.mark_blob_deleted(conn, share_id)
                    except Exception:
                        log.exception("Failed marking blob_deleted for %s", _short(share_id))
                    finally:
                        conn.close()
                else:
                    log.warning(
                        "Deferred cleanup for exhausted blob %s; another handle may still be open",
                        _short(share_id),
                    )

            # send_file() sets direct_passthrough=True, which bypasses Response.call_on_close().
            # ClosingIterator ensures FileWrapper.close() (closing `handle`) runs first on WSGI
            # response close, followed by _cleanup_exhausted_blob().
            resp.response = ClosingIterator(resp.response, _cleanup_exhausted_blob)

        return resp

    @app.post("/api/links/<share_id>/revoke")
    def revoke(share_id):
        row = load_link(share_id)
        require_owner(row)
        changed = database.revoke_file(database.get_db(), share_id, _now_ms())
        if storage.delete_blob(app.config["UPLOAD_DIR"], row["stored_filename"]):
            database.mark_blob_deleted(database.get_db(), share_id)
        log.info("Revoked %s", _short(share_id))
        return success({"share_id": share_id, "status": "revoked", "already_revoked": not changed},
                       "Link revoked" if changed else "Link was already revoked")

    @app.get("/api/links/<share_id>/status")
    def link_status(share_id):
        row = load_link(share_id)
        return success(link_view(row, _now_ms()), "Link status retrieved")

    @app.get("/api/links/<share_id>/activity")
    def link_activity(share_id):
        row = load_link(share_id)
        require_owner(row)
        try:
            limit = int(request.args.get("limit", 200))
        except ValueError:
            raise ApiError("INVALID_LIMIT", "limit must be an integer", 400)
        limit = max(1, min(limit, 500))
        rows = database.get_activity(database.get_db(), share_id, limit)
        items = [{"action": r["action"], "status": r["status"],
                  "timestamp": _iso(r["timestamp"]), "timestamp_ms": r["timestamp"]} for r in rows]
        return success({"share_id": share_id, "count": len(items), "activity": items},
                       "Activity retrieved")

    return app


def main(argv: list[str]) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    app = create_app()
    if len(argv) > 1 and argv[1] == "purge":
        with app.app_context():
            removed = app.purge_unservable(limit=100000)
        print(f"Removed {removed} unservable ciphertext file(s).")
        return 0

    ssl_context = None
    if app.config["SSL_CERT"] and app.config["SSL_KEY"]:
        ssl_context = (app.config["SSL_CERT"], app.config["SSL_KEY"])
    if not app.config["DEBUG"]:
        print("Flask's built-in server is for development. For production see README (waitress + reverse proxy).")
    app.run(host=app.config["HOST"], port=app.config["PORT"],
            debug=app.config["DEBUG"], ssl_context=ssl_context)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
