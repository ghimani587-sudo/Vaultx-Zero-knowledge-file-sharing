"""Backend tests. Run from the project root:  python -m unittest discover -s tests -v"""
from contextlib import contextmanager
import io
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

from app import create_app  # noqa: E402
import storage  # noqa: E402

IV = "AAAAAAAAAAAAAAAA"  # 12 zero bytes, base64
ORIGIN = "http://localhost:5173"


class VaultXTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.upload_dir = root / "uploads"
        self.db_path = root / "vaultx.db"
        self.app = create_app({
            "TESTING": True,
            "UPLOAD_DIR": self.upload_dir,
            "DATABASE_PATH": self.db_path,
            "CORS_ORIGINS": [ORIGIN],
        })
        self.client = self.app.test_client()

    def tearDown(self):
        self.tmp.cleanup()

    # -- helpers --
    def upload(self, data=None, client=None, **fields):
        data = os.urandom(256) if data is None else data
        form = {"file": (io.BytesIO(data), "ciphertext.bin"), "iv": IV, "expiry": "1h"}
        form.update(fields)
        form = {k: v for k, v in form.items() if v is not None}
        return (client or self.client).post("/api/upload", data=form,
                                            content_type="multipart/form-data")

    def create(self, **fields):
        r = self.upload(**fields)
        self.assertEqual(r.status_code, 201, r.get_json())
        d = r.get_json()["data"]
        return d["share_id"], d["owner_token"]

    def auth(self, token):
        return {"Authorization": f"Bearer {token}"}

    @contextmanager
    def db(self):
        c = sqlite3.connect(self.db_path)
        c.row_factory = sqlite3.Row
        try:
            yield c
        finally:
            c.close()


class UploadTests(VaultXTestCase):
    def test_upload_success_and_envelope(self):
        r = self.upload(max_downloads="3", expiry="1d")
        self.assertEqual(r.status_code, 201)
        body = r.get_json()
        self.assertTrue(body["success"])
        d = body["data"]
        self.assertEqual(len(d["share_id"]), 22)
        self.assertEqual(d["expiry"], "1d")
        self.assertEqual(d["max_downloads"], 3)
        self.assertEqual(d["file_size"], 256)
        self.assertNotIn("stored_filename", d)
        # blob stored under a random name that has nothing to do with the share id
        blobs = [p.name for p in self.upload_dir.iterdir()]
        self.assertEqual(len(blobs), 1)
        self.assertNotIn(d["share_id"], blobs[0])
        # no encryption-key-like column exists
        with self.db() as c:
            cols = [col[1] for col in c.execute("PRAGMA table_info(files)")]
        self.assertFalse([col for col in cols if "key" in col.lower()])

    def test_owner_token_stored_hashed_only(self):
        sid, token = self.create()
        with self.db() as c:
            row = c.execute("SELECT * FROM files WHERE share_id=?", (sid,)).fetchone()
        self.assertNotIn(token, [str(v) for v in tuple(row)])

    def test_validation_errors(self):
        cases = [
            (dict(file_override=None), None),
        ]
        # missing file
        r = self.client.post("/api/upload", data={"iv": IV, "expiry": "1h"},
                             content_type="multipart/form-data")
        self.assertEqual((r.status_code, r.get_json()["error"]), (400, "FILE_REQUIRED"))
        for bad_iv in ["", "not base64!!", "AAAA", "A" * 200]:
            r = self.upload(iv=bad_iv)
            self.assertEqual((r.status_code, r.get_json()["error"]), (400, "INVALID_IV"), bad_iv)
        r = self.upload(iv=None)
        self.assertEqual(r.get_json()["error"], "INVALID_IV")
        for bad_exp in ["2h", "forever", "1H"]:
            r = self.upload(expiry=bad_exp)
            self.assertEqual((r.status_code, r.get_json()["error"]), (400, "INVALID_EXPIRY"), bad_exp)
        r = self.upload(expiry=None)
        self.assertEqual(r.get_json()["error"], "INVALID_EXPIRY")
        for bad_max in ["0", "-1", "abc", "1.5", "99999", "٣"]:
            r = self.upload(max_downloads=bad_max)
            self.assertEqual((r.status_code, r.get_json()["error"]), (400, "INVALID_MAX_DOWNLOADS"), bad_max)
        r = self.upload(data=b"short")
        self.assertEqual(r.get_json()["error"], "FILE_TOO_SMALL")
        self.assertEqual(list(self.upload_dir.iterdir()), [])  # nothing left behind

    def test_too_large_rejected_and_cleaned_up(self):
        self.app.config["MAX_CIPHERTEXT_BYTES"] = 1024
        r = self.upload(data=os.urandom(2048))
        self.assertEqual(r.status_code, 413)
        self.assertEqual(r.get_json()["error"], "FILE_TOO_LARGE")
        self.assertEqual(list(self.upload_dir.iterdir()), [])

    def test_oversize_body_rejected_by_content_length(self):
        small = create_app({"TESTING": True, "UPLOAD_DIR": self.upload_dir / "x",
                            "DATABASE_PATH": self.db_path.with_name("b.db"),
                            "MAX_CIPHERTEXT_BYTES": 1024, "CORS_ORIGINS": [ORIGIN]})
        r = self.upload(data=os.urandom(200_000), client=small.test_client())
        self.assertEqual(r.status_code, 413)
        self.assertEqual(r.get_json()["error"], "FILE_TOO_LARGE")

    def test_key_material_is_rejected(self):
        forbidden = (
            "key", "encryption_key", "rawKey", "password", "passphrase",
            "salt", "wrapiv", "wrapping_iv", "wrapped_key", "key_fragment",
        )
        for field in forbidden:
            r = self.upload(**{field: "c2VjcmV0"})
            self.assertEqual((r.status_code, r.get_json()["error"]), (400, "KEY_NOT_ACCEPTED"), field)
        r = self.upload(metadata=json.dumps({"iv": IV, "expiresAt": int(time.time()*1000)+3600000,
                                              "key": "abc"}))
        self.assertEqual(r.get_json()["error"], "KEY_NOT_ACCEPTED")
        r = self.upload(metadata=json.dumps({
            "iv": IV, "expiresAt": int(time.time()*1000)+3600000,
            "nested": {"password": "secret-value"},
        }))
        self.assertEqual(r.get_json()["error"], "KEY_NOT_ACCEPTED")
        self.assertEqual(list(self.upload_dir.iterdir()), [])

    def test_self_destruct_enforces_single_download(self):
        # Even if max_downloads=5 or omitted, self_destruct forces max_downloads=1
        r = self.upload(self_destruct="true", max_downloads="5")
        self.assertEqual(r.status_code, 201, r.get_json())
        d = r.get_json()["data"]
        self.assertEqual(d["max_downloads"], 1)
        self.assertTrue(d["self_destruct"])

        meta = {"iv": IV, "expiresAt": int(time.time() * 1000) + 3600_000,
                "selfDestruct": True, "maxDownloads": 10}
        r2 = self.client.post("/api/upload", content_type="multipart/form-data", data={
            "file": (io.BytesIO(os.urandom(64)), "ciphertext.bin"),
            "metadata": json.dumps(meta)})
        self.assertEqual(r2.status_code, 201, r2.get_json())
        self.assertEqual(r2.get_json()["data"]["max_downloads"], 1)
        self.assertTrue(r2.get_json()["data"]["self_destruct"])

        bad = self.upload(self_destruct="maybe")
        self.assertEqual((bad.status_code, bad.get_json()["error"]), (400, "INVALID_SELF_DESTRUCT"))

    def test_react_adapter_metadata_shape(self):
        meta = {"fileName": "secret-plan.pdf", "mimeType": "application/pdf",
                "expiresAt": int(time.time() * 1000) + 3600_000 - 1500,
                "maxDownloads": 2, "iv": IV}
        r = self.client.post("/api/upload", content_type="multipart/form-data", data={
            "file": (io.BytesIO(os.urandom(64)), "secret-plan.pdf"),
            "metadata": json.dumps(meta)})
        self.assertEqual(r.status_code, 201, r.get_json())
        d = r.get_json()["data"]
        self.assertEqual((d["expiry"], d["max_downloads"]), ("1h", 2))
        # plaintext filename / mime type are never persisted anywhere
        with self.db() as c:
            row = c.execute("SELECT * FROM files").fetchone()
        self.assertIsNone(row["original_filename"])
        for p in [self.db_path, *self.db_path.parent.glob("vaultx.db-*"), *self.upload_dir.iterdir()]:
            self.assertNotIn(b"secret-plan", p.read_bytes(), p.name)
            self.assertNotIn(b"application/pdf", p.read_bytes(), p.name)

    def test_adapter_expiry_out_of_range(self):
        meta = {"expiresAt": int(time.time() * 1000) + 3 * 86400_000, "iv": IV}
        r = self.client.post("/api/upload", content_type="multipart/form-data", data={
            "file": (io.BytesIO(os.urandom(64)), "x"), "metadata": json.dumps(meta)})
        self.assertEqual(r.get_json()["error"], "INVALID_EXPIRY")

    def test_encrypted_filename_stored_opaque(self):
        sid, _ = self.create(encrypted_filename="Zm9vYmFy.AAAAAAAAAAAAAAAA")
        r = self.client.get(f"/api/files/{sid}")
        self.assertEqual(r.get_json()["data"]["encrypted_filename"], "Zm9vYmFy.AAAAAAAAAAAAAAAA")
        r = self.upload(encrypted_filename="has spaces / and slashes")
        self.assertEqual(r.get_json()["error"], "INVALID_ENCRYPTED_FILENAME")


class DownloadTests(VaultXTestCase):
    def test_roundtrip_returns_identical_bytes(self):
        blob = os.urandom(5000)
        sid, _ = self.create(data=blob)
        r = self.client.get(f"/api/download/{sid}", buffered=True)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.data, blob)
        self.assertEqual(r.headers["X-VaultX-IV"], IV)
        self.assertIn("attachment", r.headers["Content-Disposition"])
        self.assertEqual(r.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(r.headers["Content-Type"], "application/octet-stream")

    def test_metadata_does_not_consume_a_download(self):
        sid, _ = self.create(max_downloads="1")
        for _ in range(3):
            d = self.client.get(f"/api/files/{sid}").get_json()["data"]
        self.assertEqual((d["download_count"], d["remaining_downloads"], d["status"]), (0, 1, "active"))
        self.assertEqual(d["iv"], IV)
        self.assertNotIn("stored_filename", d)
        self.assertEqual(self.client.get(f"/api/download/{sid}", buffered=True).status_code, 200)

    def test_download_limit_sequential(self):
        sid, _ = self.create(max_downloads="2")
        self.assertEqual(self.client.get(f"/api/download/{sid}", buffered=True).status_code, 200)
        self.assertEqual(self.client.get(f"/api/download/{sid}", buffered=True).status_code, 200)
        r = self.client.get(f"/api/download/{sid}", buffered=True)
        self.assertEqual((r.status_code, r.get_json()["error"]), (410, "DOWNLOAD_LIMIT_REACHED"))
        d = self.client.get(f"/api/links/{sid}/status").get_json()["data"]
        self.assertEqual((d["status"], d["download_count"], d["remaining_downloads"]), ("exhausted", 2, 0))

    def test_download_limit_holds_under_concurrency(self):
        sid, _ = self.create(max_downloads="3")
        results = []
        lock = threading.Lock()
        barrier = threading.Barrier(16)

        def worker():
            c = self.app.test_client()
            barrier.wait()
            r = c.get(f"/api/download/{sid}", buffered=True)
            with lock:
                results.append(r.status_code)

        threads = [threading.Thread(target=worker) for _ in range(16)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(results.count(200), 3, results)
        self.assertEqual(results.count(410), 13, results)
        with self.db() as c:
            count = c.execute("SELECT download_count FROM files").fetchone()[0]
        self.assertEqual(count, 3)

    def test_database_itself_refuses_to_exceed_limit(self):
        sid, _ = self.create(max_downloads="1")
        with self.db() as c:
            with self.assertRaises(sqlite3.IntegrityError):
                c.execute("UPDATE files SET download_count = 2 WHERE share_id=?", (sid,))

    def test_expired_link(self):
        sid, _ = self.create()
        with self.db() as c:
            c.execute("UPDATE files SET expires_at = ?", (int(time.time() * 1000) - 1000,))
            c.commit()
        r = self.client.get(f"/api/download/{sid}", buffered=True)
        self.assertEqual((r.status_code, r.get_json()["error"]), (410, "LINK_EXPIRED"))
        d = self.client.get(f"/api/files/{sid}").get_json()["data"]
        self.assertEqual((d["status"], d["iv"]), ("expired", None))
        with self.db() as c:
            row = c.execute("SELECT download_count, blob_deleted FROM files WHERE share_id=?", (sid,)).fetchone()
        self.assertEqual((row["download_count"], row["blob_deleted"]), (0, 1))
        self.assertEqual(list(self.upload_dir.iterdir()), [])

    def test_range_requests_do_not_get_partial_content(self):
        blob = os.urandom(1000)
        sid, _ = self.create(data=blob, max_downloads="5")
        r = self.client.get(f"/api/download/{sid}", buffered=True, headers={"Range": "bytes=0-9"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(len(r.data), 1000)

    def test_missing_blob_does_not_cost_a_download(self):
        sid, _ = self.create(max_downloads="1")
        for p in self.upload_dir.iterdir():
            p.unlink()
        r = self.client.get(f"/api/download/{sid}", buffered=True)
        self.assertEqual((r.status_code, r.get_json()["error"]), (410, "FILE_UNAVAILABLE"))
        with self.db() as c:
            count = c.execute("SELECT download_count FROM files").fetchone()[0]
        self.assertEqual(count, 0)

    def test_exhausted_blob_is_deleted_immediately_after_download(self):
        blob = os.urandom(512)
        sid, _ = self.create(data=blob, max_downloads="2")
        self.assertEqual(len(list(self.upload_dir.iterdir())), 1)
        r1 = self.client.get(f"/api/download/{sid}", buffered=True)
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.data, blob)
        self.assertEqual(len(list(self.upload_dir.iterdir())), 1)

        # Unbuffered streaming verifies blob is NOT deleted until response finishes and closes.
        r2 = self.client.get(f"/api/download/{sid}", buffered=False)
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(len(list(self.upload_dir.iterdir())), 1)
        self.assertEqual(r2.get_data(), blob)
        r2.close()
        self.assertEqual(list(self.upload_dir.iterdir()), [])
        with self.db() as c:
            row = c.execute("SELECT blob_deleted, download_count FROM files WHERE share_id=?", (sid,)).fetchone()
        self.assertEqual((row["blob_deleted"], row["download_count"]), (1, 2))

    def test_self_destruct_deletes_blob_after_first_download(self):
        blob = os.urandom(256)
        sid, _ = self.create(data=blob, self_destruct="true", max_downloads="5")
        r1 = self.client.get(f"/api/download/{sid}", buffered=True)
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.data, blob)
        self.assertEqual(list(self.upload_dir.iterdir()), [])
        r2 = self.client.get(f"/api/download/{sid}", buffered=True)
        self.assertEqual((r2.status_code, r2.get_json()["error"]), (410, "DOWNLOAD_LIMIT_REACHED"))

    def test_deferred_cleanup_fallback_when_windows_handle_locks_blob(self):
        blob = os.urandom(256)
        sid, _ = self.create(data=blob, self_destruct="true")
        blob_path = next(self.upload_dir.iterdir())
        # Simulate another concurrent reader still holding an open OS handle on Windows.
        with open(blob_path, "rb"):
            with self.assertLogs("vaultx", level="WARNING") as logs:
                r1 = self.client.get(f"/api/download/{sid}", buffered=True)
                self.assertEqual(r1.status_code, 200)
                self.assertEqual(r1.data, blob)
        self.assertTrue(any("Deferred cleanup" in m for m in logs.output))
        with self.db() as c:
            deleted_flag = c.execute("SELECT blob_deleted FROM files WHERE share_id=?", (sid,)).fetchone()[0]
        self.assertEqual(deleted_flag, 0)
        self.assertEqual(len(list(self.upload_dir.iterdir())), 1)

        # Fallback cleanup via purge_unservable removes the blob once the handle is released.
        with self.app.app_context():
            self.assertEqual(self.app.purge_unservable(), 1)
        self.assertEqual(list(self.upload_dir.iterdir()), [])
        with self.db() as c:
            deleted_flag = c.execute("SELECT blob_deleted FROM files WHERE share_id=?", (sid,)).fetchone()[0]
        self.assertEqual(deleted_flag, 1)


class RevokeAndActivityTests(VaultXTestCase):
    def test_revoke_requires_owner_token(self):
        sid, token = self.create()
        r = self.client.post(f"/api/links/{sid}/revoke")
        self.assertEqual((r.status_code, r.get_json()["error"]), (401, "OWNER_TOKEN_REQUIRED"))
        r = self.client.post(f"/api/links/{sid}/revoke", headers=self.auth("wrong-token"))
        self.assertEqual((r.status_code, r.get_json()["error"]), (403, "INVALID_OWNER_TOKEN"))
        self.assertEqual(self.client.get(f"/api/download/{sid}", buffered=True).status_code, 200)  # still alive

    def test_revoke_blocks_downloads_and_deletes_ciphertext(self):
        sid, token = self.create()
        r = self.client.post(f"/api/links/{sid}/revoke", headers=self.auth(token))
        self.assertEqual(r.status_code, 200)
        self.assertFalse(r.get_json()["data"]["already_revoked"])
        r = self.client.get(f"/api/download/{sid}", buffered=True)
        self.assertEqual((r.status_code, r.get_json()["error"]), (410, "LINK_REVOKED"))
        self.assertEqual(
            self.client.get(f"/api/links/{sid}/status").get_json()["data"]["status"], "revoked")
        self.assertEqual(list(self.upload_dir.iterdir()), [])
        again = self.client.post(f"/api/links/{sid}/revoke", headers=self.auth(token))
        self.assertEqual(again.status_code, 200)
        self.assertTrue(again.get_json()["data"]["already_revoked"])

    def test_token_for_one_link_does_not_work_on_another(self):
        a, _ = self.create()
        _, token_b = self.create()
        r = self.client.post(f"/api/links/{a}/revoke", headers=self.auth(token_b))
        self.assertEqual(r.status_code, 403)

    def test_activity_log(self):
        sid, token = self.create(max_downloads="1")
        self.client.get(f"/api/download/{sid}", buffered=True)
        self.client.get(f"/api/download/{sid}", buffered=True)  # denied: exhausted
        self.client.post(f"/api/links/{sid}/revoke", headers=self.auth(token))
        self.assertEqual(self.client.get(f"/api/links/{sid}/activity").status_code, 401)
        r = self.client.get(f"/api/links/{sid}/activity", headers=self.auth(token))
        items = r.get_json()["data"]["activity"]
        self.assertEqual([(i["action"], i["status"]) for i in items],
                         [("upload", "success"), ("download", "success"),
                          ("download", "exhausted"), ("revoke", "success")])
        self.assertTrue(all("timestamp" in i and "timestamp_ms" in i for i in items))
        # nothing identifying is logged
        with self.db() as c:
            cols = [col[1] for col in c.execute("PRAGMA table_info(access_logs)")]
        self.assertEqual(cols, ["id", "share_id", "action", "timestamp", "status"])

    def test_purge_removes_expired_ciphertext(self):
        sid, _ = self.create()
        with self.db() as c:
            c.execute("UPDATE files SET expires_at = 1")
            c.commit()
        with self.app.app_context():
            self.assertEqual(self.app.purge_unservable(), 1)
        self.assertEqual(list(self.upload_dir.iterdir()), [])


class RobustnessTests(VaultXTestCase):
    def test_bad_ids_are_not_found(self):
        for bad in ["short", "x" * 22, "..%2F..%2Fetc%2Fpasswd", "a" * 100, "%00"]:
            for path in ("/api/files/", "/api/download/", "/api/links/{}/status"):
                url = path.format(bad) if "{}" in path else path + bad
                r = self.client.get(url)
                self.assertIn(r.status_code, (404,), url)
                self.assertFalse(r.get_json()["success"])

    def test_json_errors_everywhere(self):
        r = self.client.get("/api/nope")
        self.assertEqual((r.status_code, r.get_json()["error"]), (404, "NOT_FOUND"))
        r = self.client.get("/api/upload")
        self.assertEqual((r.status_code, r.get_json()["error"]), (405, "METHOD_NOT_ALLOWED"))

    def test_uploads_are_not_served_statically(self):
        self.create()
        name = next(self.upload_dir.iterdir()).name
        for url in (f"/uploads/{name}", f"/static/{name}", f"/{name}"):
            self.assertEqual(self.client.get(url).status_code, 404)

    def test_storage_path_safety(self):
        for bad in ["../x.bin", "..\\x.bin", "/etc/passwd", "a.bin", "g" * 32 + ".bin", "x" * 32]:
            with self.assertRaises(storage.StorageError):
                storage.resolve_blob_path(self.upload_dir, bad)
        ok = storage.resolve_blob_path(self.upload_dir, "a" * 32 + ".bin")
        self.assertEqual(ok.parent, self.upload_dir.resolve())

    def test_cors_allows_only_configured_origin(self):
        r = self.client.get("/api/health", headers={"Origin": ORIGIN})
        self.assertEqual(r.headers.get("Access-Control-Allow-Origin"), ORIGIN)
        r = self.client.get("/api/health", headers={"Origin": "https://evil.example"})
        self.assertIsNone(r.headers.get("Access-Control-Allow-Origin"))

    def test_https_enforcement_when_enabled(self):
        app = create_app({"TESTING": True, "UPLOAD_DIR": self.upload_dir,
                          "DATABASE_PATH": self.db_path, "REQUIRE_HTTPS": True,
                          "CORS_ORIGINS": [ORIGIN]})
        c = app.test_client()
        self.assertEqual(c.get("/api/health").status_code, 426)
        self.assertEqual(c.get("/api/health", base_url="https://localhost").status_code, 200)


if __name__ == "__main__":
    unittest.main()
