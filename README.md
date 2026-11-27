# VAULTX --- Zero-Knowledge Secure File Sharing

```{=html}
<p align="center">
```
`<strong>`{=html}Share sensitive files with client-side encryption,
controlled access, and downloadable links.`</strong>`{=html}
```{=html}
</p>
```
VAULTX is a secure file-sharing application designed to reduce
server-side exposure of confidential documents. Files are encrypted in
the sender's browser before upload. The server stores and serves
encrypted file data, while decryption takes place in the recipient's
browser.

> **Security note:** VAULTX is a hackathon/development project. Its
> architecture is designed so the backend does not receive the file
> encryption key or plaintext file contents. This does not mean that
> every aspect of the system has been independently security-audited.
> Use test data until a formal security review and production deployment
> hardening are complete.

## The Problem

Sharing sensitive documents through ordinary channels can expose private
information to unauthorized access. Many file-sharing services process
or store files in a way that requires users to trust the service with
their contents.

VAULTX addresses this problem by encrypting files client-side and adding
controls over how shared links can be accessed.

## How It Works

1.  **Select a file:** The sender chooses a file in the web application.
2.  **Encrypt in the browser:** VAULTX uses the Web Crypto API and
    AES-256-GCM to encrypt the file before upload.
3.  **Upload ciphertext:** The browser sends encrypted file data and
    required metadata to the Flask backend. The encryption key is not
    included in the upload request.
4.  **Create a share link:** VAULTX creates a shareable link. Key
    material is carried in the URL fragment, which is not sent as part
    of the normal HTTP request.
5.  **Decrypt in the recipient's browser:** The recipient's browser
    retrieves the encrypted file and decrypts it locally.
6.  **Apply access controls:** The backend enforces link expiration,
    download limits, revocation, and access-event logging.

## Features

-   **Client-side encryption and decryption** using the Web Crypto API.
-   **AES-256-GCM** authenticated encryption for file contents.
-   **Password-protected sharing** using PBKDF2-based key derivation and
    key wrapping.
-   **Shareable links** with configurable expiration periods.
-   **Download limits** to restrict repeated access.
-   **Self-destructing links** configured for a single permitted
    download, with backend cleanup of the encrypted file after the final
    download response closes.
-   **Link revocation** by the sender.
-   **Access activity logs** for events such as uploads, successful
    downloads, and exhausted download attempts.
-   **Sender dashboard** showing locally indexed shares and
    server-reported status/activity where available.
-   **Metadata-only local sender history**; the local index is designed
    not to retain ciphertext copies, content keys, passwords, or key
    fragments.

## Technology Stack

  Layer          Technologies
  -------------- ---------------------------------------------------
  Frontend       React, TypeScript, TanStack Start
  Styling / UI   Existing project UI components
  Backend        Python, Flask
  Database       SQLite
  Cryptography   Web Crypto API, AES-256-GCM, PBKDF2
  Testing        Vitest, TypeScript compiler, Flask unittest suite

## Project Structure

``` text
VAULTX-HACKATHON/
├── frontend-project/
│   ├── src/
│   │   ├── lib/
│   │   │   ├── vault-crypto.ts
│   │   │   ├── vault-store.ts
│   │   │   └── vaultx-api.ts
│   │   ├── routes/
│   │   │   ├── upload.tsx
│   │   │   ├── receive.$id.tsx
│   │   │   ├── share.$id.tsx
│   │   │   ├── dashboard.tsx
│   │   │   └── receipt.$id.tsx
│   │   └── test/
│   ├── .env.example
│   └── package.json
└── backend-project/
    ├── backend/
    │   ├── app.py
    │   ├── config.py
    │   ├── database.py
    │   ├── security.py
    │   └── storage.py
    ├── tests/
    ├── uploads/
    ├── data/
    └── requirements.txt
```

## Getting Started

### Prerequisites

-   Python 3.12 recommended for the backend environment used during
    development.
-   Node.js and npm for the frontend.
-   Git.

### 1. Clone the repository

``` bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd VAULTX-HACKATHON
```

Replace the placeholder with your actual GitHub repository URL. If you
cloned into a differently named folder, use that folder name.

### 2. Configure and start the backend

Open a terminal:

``` bash
cd backend-project
python -m venv .venv
```

Activate the virtual environment.

**Windows PowerShell:**

``` powershell
.\.venv\Scripts\Activate.ps1
```

**macOS / Linux:**

``` bash
source .venv/bin/activate
```

Install backend dependencies and start Flask:

``` bash
pip install -r requirements.txt
python backend/app.py
```

The default local API address is:

``` text
http://127.0.0.1:5000
```

Check the health endpoint:

``` text
http://127.0.0.1:5000/api/health
```

### 3. Configure and start the frontend

Open a second terminal from the repository root:

``` bash
cd frontend-project
npm install
```

Create a local environment file by copying the example:

**Windows PowerShell:**

``` powershell
Copy-Item .env.example .env.local
```

**macOS / Linux:**

``` bash
cp .env.example .env.local
```

Set the API base URL in `frontend-project/.env.local`:

``` env
VITE_API_BASE_URL=http://127.0.0.1:5000
```

Start the development server:

``` bash
npm run dev -- --port 5173
```

Open the frontend using:

``` text
http://localhost:5173
```

Keep the backend and frontend terminals running while using the
application. The backend CORS configuration must allow the frontend
origin. The default development configuration includes
`http://localhost:5173`; use a matching origin when changing the
frontend port or host.

## Application Routes

  Route            Purpose
  ---------------- ---------------------------------------------
  `/upload`        Encrypt a file and create a share link
  `/receive/:id`   Retrieve and decrypt a shared file
  `/share/:id`     View share information and revoke access
  `/dashboard`     Review sender-side share history and status
  `/receipt/:id`   View share details and recorded activity

## API Overview

The Flask backend exposes these main endpoints:

  ----------------------------------------------------------------------------
  Method                  Endpoint                     Purpose
  ----------------------- ---------------------------- -----------------------
  `GET`                   `/api/health`                Backend health check

  `POST`                  `/api/upload`                Upload encrypted file
                                                       data

  `GET`                   `/api/files/<id>`            Retrieve file/link
                                                       metadata

  `GET`                   `/api/download/<id>`         Download encrypted file
                                                       data

  `POST`                  `/api/links/<id>/revoke`     Revoke a link using the
                                                       owner token

  `GET`                   `/api/links/<id>/status`     Retrieve link status

  `GET`                   `/api/links/<id>/activity`   Retrieve
                                                       owner-authorized
                                                       activity logs
  ----------------------------------------------------------------------------

The upload response provides a share ID and an owner token. The owner
token authorizes sender-side actions such as revocation and activity
access; it is not the file encryption key.

## Security Design

-   **Encryption happens before upload:** Plaintext file contents are
    encrypted in the browser.
-   **Key separation:** The content key is carried in the URL fragment,
    not in the normal HTTP request path or query string.
-   **Authenticated encryption:** AES-GCM provides confidentiality and
    integrity checks for encrypted content.
-   **Password protection:** PBKDF2 derives a wrapping key locally to
    protect the content key.
-   **Server-side controls:** The backend manages expiration, download
    limits, revocation, and access events.
-   **No server-side decryption:** The backend is not designed to
    decrypt uploaded file contents.

### Important Security Limitations

-   URL fragments protect key material from being sent in ordinary HTTP
    requests, but anyone who obtains the complete share link may obtain
    the key unless password protection is enabled.
-   Access logs record system events such as link access and download
    requests. They cannot prove that a recipient opened, viewed, or
    successfully decrypted a file.
-   The server may still process metadata such as file size, timestamps,
    link status, and download counts.
-   Expired files with no subsequent cleanup-triggering activity may
    remain on disk until the backend's cleanup process runs.
-   Browser-side owner-token storage has an XSS exposure risk. A strict
    Content Security Policy and careful frontend security review are
    required before public deployment.
-   Production deployment requires HTTPS/TLS, secure proxy
    configuration, rate limiting, hardened CORS, a strict Content
    Security Policy, secure secret/configuration management, and an
    independent security assessment.
-   The current project should not be treated as a substitute for a
    professionally audited secure document-management service.

## Testing and Verification

The integration work was reported with the following results:

-   Frontend tests: **22 passed**.
-   TypeScript check: **0 errors**.
-   Frontend production build: **passed**.
-   Backend tests from the earlier hardening phase: **32 passed**.
-   Live Flask + HTTP smoke test: upload, metadata retrieval, encrypted
    download, decryption, download-limit enforcement, activity logging,
    and encrypted-file cleanup were exercised.

A manual two-browser UI test (sender in one browser and recipient in
another) remains an important final validation step. Test the
wrong-password flow, successful download, download limits, self-destruct
behavior, and link revocation before presenting the application.

To run the frontend checks:

``` bash
npm test
npx tsc --noEmit
npm run build
```

To run the backend tests, from `backend-project` with its virtual
environment activated:

``` bash
python -m unittest discover -s tests -v
```

## Screenshots

Add screenshots of the actual running application here. Suggested
screenshots:

-   Upload page
-   Password-protected share flow
-   Recipient download page
-   Sender dashboard
-   Access activity / receipt page

Example Markdown (replace the paths with screenshots committed to your
repository):

``` markdown
![VAULTX Upload Page](docs/screenshots/upload.png)
![VAULTX Dashboard](docs/screenshots/dashboard.png)
```

## Future Improvements

-   Complete manual cross-browser testing and broaden automated
    end-to-end coverage.
-   Add a strict Content Security Policy and stronger browser-side token
    protections.
-   Add production-grade rate limiting and deployment hardening.
-   Conduct an independent cryptographic and application security
    review.
-   Improve automated cleanup and operational monitoring.

## Contributors

Add the names and GitHub profiles of all project contributors here.

## License

No license has been specified yet. Add a `LICENSE` file and update this
section if you decide to publish the project under an open-source
license.

