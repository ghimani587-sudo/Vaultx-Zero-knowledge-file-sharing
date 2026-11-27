# VAULTX — Full Product Experience

## Product scope
- Replace the starter screen with a premium cybersecurity landing page, including the product overview, three-step flow, and security architecture toggle.
- Build usable dashboard sections for overview, files, shared links, activity, privacy receipt, and settings, plus a full upload and secure-link success flow.
- Add public receiver and privacy receipt pages so a judge can complete the end-to-end journey from selecting a file to decrypting it.

## Experience and security
- Use the browser Web Crypto API for real AES-256-GCM encryption and decryption. Keep the raw key only in the share URL fragment and never send it to an API or save it in browser storage.
- Store encrypted bytes and non-secret metadata in IndexedDB for this browser-only MVP. Clearly label transfer, storage, and verification as local demonstration behavior; do not imply a connected server or verified remote security.
- Provide expiry, password gate, download limit, self-destruct, revocation, copy-link feedback, drag-and-drop, and receiver success/error states where they can be meaningfully enforced locally.

## Implementation approach
- Keep TanStack Start and its file-based routing; add focused shared product modules and explicit routes for dashboard, upload, share result, receiver, and receipt.
- Apply the supplied midnight/electric-blue visual direction through semantic design tokens, responsive layouts, Lucide icons, and lightweight CSS motion.
- Add focused tests for encryption-key handling and configured link limits/expiry; run the existing routing test and the relevant new tests.
- Update the root technical notes for the added product-module boundaries, then verify the upload-to-receiver journey in the running preview.

## Technical boundaries
- No Lovable Cloud, separate backend, or fake API responses. Prepare a small browser-safe API adapter using `VITE_API_BASE_URL` as a future Flask integration seam without pretending it is connected.
- Never store decryption keys in localStorage, sessionStorage, or IndexedDB, and never place them in query parameters or requests.
