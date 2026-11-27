# VaultX backend (Flask + SQLite)

Stores **ciphertext only** and enforces expiry, revocation and download limits.
Encryption and decryption happen in the browser. The server never receives,
stores, logs or processes an encryption key, and it **does not verify** that the
bytes it stores are really AES-GCM output. It treats them as opaque.

```
VaultX/
├── backend/
│   ├── app.py        Flask app factory + all routes
│   ├── database.py   SQLite schema + parameterized queries (atomic download claim)
│   ├── security.py   token generation, input validation, access policy
│   ├── storage.py    ciphertext blobs on disk, path safety, size-limited writes
│   └── config.py     env-driven configuration
├── uploads/          ciphertext blobs (random names, never served statically)
├── data/             SQLite database (created on first run)
├── tests/test_api.py
├── frontend-integration/vaultx-api.ts   drop-in adapter for the React app
└── requirements.txt
```

## Run it (Windows, PowerShell)

```powershell
cd VaultX
py -m venv .venv
.\.venv\Scripts\Activate.ps1      # if blocked: Set-ExecutionPolicy -Scope Process Bypass
pip install -r requirements.txt
python backend\app.py
```

Server: http://127.0.0.1:5000 (check `http://127.0.0.1:5000/api/health`).
macOS/Linux: `python3 -m venv .venv && source .venv/bin/activate`, then the same `pip`/`python` steps.

Allow your frontend origin (default allows localhost 5173, 8080 and 3000):

```powershell
$env:VAULTX_CORS_ORIGINS = "http://localhost:8080,https://vaultx.example.com"
python backend\app.py
```

### Tests

```powershell
python -m unittest discover -s tests -v
```

## Configuration (environment variables)

| Variable | Default | Purpose |
|---|---|---|
| `VAULTX_CORS_ORIGINS` | localhost 5173/8080/3000 | Comma-separated exact frontend origins |
| `VAULTX_UPLOAD_DIR` | `./uploads` | Where ciphertext is stored (keep outside web roots) |
| `VAULTX_DB_PATH` | `./data/vaultx.db` | SQLite file |
| `VAULTX_HOST` / `VAULTX_PORT` | `127.0.0.1` / `5000` | Dev server bind |
| `VAULTX_MAX_DOWNLOADS_LIMIT` | `1000` | Upper bound for `max_downloads` |
| `VAULTX_EXPIRY_TOLERANCE_MS` | `600000` | Clock-skew slack when client sends `expiresAt` |
| `VAULTX_TRUST_PROXY` | `false` | Set `true` behind nginx/Caddy so HTTPS is detected |
| `VAULTX_REQUIRE_HTTPS` | `false` | Reject non-HTTPS requests with 426 |
| `VAULTX_ENABLE_HSTS` | `false` | Send `Strict-Transport-Security` (enable only once HTTPS works) |
| `VAULTX_SSL_CERT` / `VAULTX_SSL_KEY` | unset | Local HTTPS on the dev server |
| `VAULTX_LOG_REQUESTS` | `false` | Werkzeug access log (off: URLs contain share IDs) |

### Production-ish deployment

Run behind a TLS-terminating reverse proxy with a real WSGI server. On Windows:

```powershell
pip install waitress
$env:VAULTX_TRUST_PROXY="true"; $env:VAULTX_REQUIRE_HTTPS="true"; $env:VAULTX_ENABLE_HSTS="true"
cd backend
waitress-serve --listen=127.0.0.1:5000 --call app:create_app
```

SQLite + local disk means **one machine, one process group**. Don't scale this out horizontally.

---

## API contract

All JSON responses use one envelope.

```json
{ "success": true,  "data": { }, "message": "Operation successful" }
{ "success": false, "error": "LINK_EXPIRED", "message": "This link has expired" }
```

Timestamps come as ISO-8601 UTC (`expires_at`) and epoch milliseconds (`expires_at_ms`).
Share IDs are 22 URL-safe characters (128 random bits). Anything else returns `404 LINK_NOT_FOUND`.

### `POST /api/upload`  (multipart/form-data)

| Field | Required | Notes |
|---|---|---|
| `file` | yes | Ciphertext bytes. Max 25 MiB + 1 KiB (AES-GCM overhead headroom), min 16 bytes. The multipart filename is ignored. |
| `iv` | yes | Base64 of exactly 12 bytes |
| `expiry` | yes* | `1h`, `1d` or `7d`. Expiry is computed on the **server** clock. |
| `max_downloads` | no | Integer 1 to 1000; empty/absent means unlimited |
| `encrypted_filename` | no | Opaque string the **client encrypted**, stored verbatim (max 1024 chars of `A-Za-z0-9+/=_.:-`) |
| `metadata` | no | JSON alternative used by the React adapter: `{iv, expiresAt, maxDownloads}`. Explicit form fields win. `fileName` / `mimeType` inside it are discarded. |

\* or `metadata.expiresAt` (ms) within tolerance of now+1h / 1d / 7d.

Any field named `key`, `encryption_key`, `rawKey`, `aes_key`, `secret` is rejected (`KEY_NOT_ACCEPTED`).

`201`:
```json
{ "success": true, "message": "File uploaded", "data": {
  "share_id": "JykLJolkplfOTMB5ZEozQQ",
  "owner_token": "n75FV9...",       // shown ONCE; only its SHA-256 is stored
  "file_size": 1024, "expiry": "1h",
  "expires_at": "2026-11-26T05:39:23Z", "expires_at_ms": 1795671563900,
  "max_downloads": 2 } }
```

### `GET /api/files/<share_id>`  (public)

`data`: `share_id, status, file_size, created_at(_ms), expires_at(_ms), max_downloads, download_count, remaining_downloads, iv, encrypted_filename`.
`iv` is `null` unless `status == "active"`. Does **not** consume a download. No storage paths are exposed.

### `GET /api/download/<share_id>`  (public)

Returns raw ciphertext: `200`, `application/octet-stream`, `Content-Disposition: attachment; filename="vaultx-<8 chars>.bin"`, header `X-VaultX-IV`. Range requests are ignored on purpose. Each successful response consumes one download.
Errors are JSON: `404 LINK_NOT_FOUND`, `410 LINK_EXPIRED | LINK_REVOKED | DOWNLOAD_LIMIT_REACHED | FILE_UNAVAILABLE`.

### `POST /api/links/<share_id>/revoke`  (owner)

Header `Authorization: Bearer <owner_token>`. Idempotent. Deletes the ciphertext. `data`: `{share_id, status:"revoked", already_revoked}`.
Errors: `401 OWNER_TOKEN_REQUIRED`, `403 INVALID_OWNER_TOKEN`.

### `GET /api/links/<share_id>/status`  (public)

`data`: `share_id, status (active|expired|revoked|exhausted), file_size, created_at(_ms), expires_at(_ms), max_downloads, download_count, remaining_downloads`.

### `GET /api/links/<share_id>/activity`  (owner)

Header `Authorization: Bearer <owner_token>`, optional `?limit=` (max 500).
`data`: `{share_id, count, activity:[{action, status, timestamp, timestamp_ms}]}` oldest first.
`action` is `upload | download | revoke`; `status` is `success | expired | revoked | exhausted`.

### Error codes

`FILE_REQUIRED, FILE_TOO_LARGE(413), FILE_TOO_SMALL, INVALID_IV, INVALID_EXPIRY, INVALID_MAX_DOWNLOADS, INVALID_METADATA, INVALID_ENCRYPTED_FILENAME, INVALID_LIMIT, KEY_NOT_ACCEPTED, LINK_NOT_FOUND(404), LINK_EXPIRED(410), LINK_REVOKED(410), DOWNLOAD_LIMIT_REACHED(410), FILE_UNAVAILABLE(410), OWNER_TOKEN_REQUIRED(401), INVALID_OWNER_TOKEN(403), HTTPS_REQUIRED(426), NOT_FOUND, METHOD_NOT_ALLOWED, INTERNAL_ERROR(500)`

---

## Try it with curl (Windows: use `curl.exe`, not the PowerShell alias)

```powershell
# Fake "ciphertext" (in the real app the browser produces this)
python -c "import os; open('sample.bin','wb').write(os.urandom(1024))"

curl.exe -s -F "file=@sample.bin;type=application/octet-stream" -F "iv=AAAAAAAAAAAAAAAA" -F "expiry=1h" -F "max_downloads=2" http://127.0.0.1:5000/api/upload
# copy share_id and owner_token from the response:
$ID="<share_id>"; $TOKEN="<owner_token>"

curl.exe -s http://127.0.0.1:5000/api/files/$ID
curl.exe -s -o out.bin -D - http://127.0.0.1:5000/api/download/$ID
curl.exe -s http://127.0.0.1:5000/api/links/$ID/status
curl.exe -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:5000/api/links/$ID/activity
curl.exe -s -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:5000/api/links/$ID/revoke
curl.exe -s -w "`n[%{http_code}]`n" http://127.0.0.1:5000/api/download/$ID   # 410 LINK_REVOKED
```

(bash: use `$ID`/`$TOKEN` variables the same way, with `\` line continuations.)

---

## Assumptions and deliberate deviations from the brief

1. **Owner token for revoke and activity.** The brief has no auth, but the share ID is also in the link the *receiver* holds, so without a separate secret any recipient could revoke the link or read its access history. Upload returns a one-time `owner_token`; only its hash is stored. Status and metadata stay public because the receiver needs them.
2. **Filenames.** The brief says to avoid storing readable names, but the receiver UI shows and saves under the original name. The server therefore accepts only a **client-encrypted** name (`encrypted_filename`) and ignores plaintext names and MIME types. The current React app does not produce one yet (see below).
3. **Password protection is client-side.** The frontend wraps the AES key with a PBKDF2-derived key and puts the wrapped key in the URL fragment, so the server has nothing to check. `password_hash` exists in the schema as requested, but nothing writes to it. Don't add a server-side password check on top without a clear reason: it would not protect the ciphertext from someone holding the database.
4. **Download counting** happens when a download is *granted*, not when the client finishes receiving it. An interrupted download still uses one. The count and policy check are one atomic SQL statement, plus a `CHECK` constraint in the schema as backstop.
5. **Revoked, expired and exhausted ciphertext is deleted** opportunistically (on revoke, after each upload, and via `python backend\app.py purge`). The rows and activity log remain. There is no background scheduler.
6. **Extra columns:** `owner_token_hash`, `blob_deleted`. **Extra endpoint:** `GET /api/health`.
7. **Not included:** rate limiting and authentication beyond the owner token. Anyone holding a valid share ID can generate "denied" log rows. Add rate limiting at your reverse proxy before exposing this publicly.
8. **Logs** contain no IPs, user agents, filenames, tokens, or full share IDs (6-character prefix only). Werkzeug's own access log is off by default because it prints URLs.

## Frontend integration

The React app in `vaultx-secure-sharing-main` currently runs entirely on a local IndexedDB vault. Its `src/lib/vaultx-api.ts` is an unused stub, and no route calls it. To connect it:

1. Copy `frontend-integration/vaultx-api.ts` over `src/lib/vaultx-api.ts` and set `VITE_API_BASE_URL=http://127.0.0.1:5000`.
2. Wire the upload, receive, share and dashboard routes to those functions instead of `vault-store.ts`.
3. To keep filenames working, have the browser encrypt `{name, type}` with the file key and a fresh IV, and send it as `encrypted_filename`; decrypt it on the receive page.
4. Add the frontend origin to `VAULTX_CORS_ORIGINS`.
