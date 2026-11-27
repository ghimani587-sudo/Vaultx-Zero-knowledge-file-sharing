/**
 * Drop-in replacement for src/lib/vaultx-api.ts in the React frontend.
 *
 * Same exported function names and signatures as the original adapter, but it
 * speaks the real Flask contract: unwraps the {success,data,message} envelope,
 * keeps the per-link owner token, and never sends the file name, MIME type or
 * any key material to the server.
 *
 * Set VITE_API_BASE_URL=http://127.0.0.1:5000 in the frontend's .env
 */
export interface CiphertextUpload {
  fileName: string; // kept for signature compatibility; NOT sent to the server
  mimeType: string; // kept for signature compatibility; NOT sent to the server
  expiresAt: number;
  maxDownloads: number | null;
  ciphertext: Blob;
  iv: string;
}

export interface ApiLinkStatus {
  status: "active" | "expired" | "revoked" | "exhausted";
  downloads: number;
  expiresAt: number;
}

interface Envelope<T> {
  success: boolean;
  data?: T;
  error?: string;
  message?: string;
}

export class VaultXApiError extends Error {
  constructor(
    public code: string,
    message: string,
    public httpStatus: number,
  ) {
    super(message);
  }
}

const OWNER_TOKEN_PREFIX = "vaultx:owner-token:";

function apiUrl(path: string): string {
  const baseUrl = import.meta.env["VITE_API_BASE_URL"]?.trim();
  if (!baseUrl) {
    throw new Error("The VaultX API is not connected. This build uses this browser's local vault.");
  }
  return `${baseUrl.replace(/\/$/, "")}${path}`;
}

// The owner token authorises revoke + activity. It is NOT part of the share link.
function saveOwnerToken(id: string, token: string): void {
  try { localStorage.setItem(OWNER_TOKEN_PREFIX + id, token); } catch { /* storage unavailable */ }
}
function authHeaders(id: string): HeadersInit {
  try {
    const token = localStorage.getItem(OWNER_TOKEN_PREFIX + id);
    return token ? { Authorization: `Bearer ${token}` } : {};
  } catch { return {}; }
}

async function parse<T>(response: Response): Promise<T> {
  let body: Envelope<T> | null = null;
  try { body = (await response.json()) as Envelope<T>; } catch { /* non-JSON error */ }
  if (!response.ok || !body?.success) {
    throw new VaultXApiError(
      body?.error ?? "REQUEST_FAILED",
      body?.message ?? `VaultX service request failed (${response.status}).`,
      response.status,
    );
  }
  return body.data as T;
}

export async function uploadCiphertext(payload: CiphertextUpload): Promise<{ id: string }> {
  const body = new FormData();
  // Generic filename: the real one must not leave the browser in plaintext.
  body.set("file", payload.ciphertext, "ciphertext.bin");
  body.set("metadata", JSON.stringify({
    expiresAt: payload.expiresAt,
    maxDownloads: payload.maxDownloads,
    iv: payload.iv,
  }));
  const data = await parse<{ share_id: string; owner_token: string }>(
    await fetch(apiUrl("/api/upload"), { method: "POST", body }),
  );
  saveOwnerToken(data.share_id, data.owner_token);
  return { id: data.share_id };
}

export async function getFileMetadata(id: string): Promise<Record<string, unknown>> {
  return parse(await fetch(apiUrl(`/api/files/${encodeURIComponent(id)}`)));
}

export async function downloadCiphertext(id: string): Promise<Blob> {
  const response = await fetch(apiUrl(`/api/download/${encodeURIComponent(id)}`));
  if (!response.ok) await parse(response); // throws a typed error (LINK_EXPIRED, ...)
  return response.blob();
}

export async function revokeRemoteLink(id: string): Promise<void> {
  await parse(await fetch(apiUrl(`/api/links/${encodeURIComponent(id)}/revoke`), {
    method: "POST",
    headers: authHeaders(id),
  }));
}

export async function getRemoteLinkStatus(id: string): Promise<ApiLinkStatus> {
  const d = await parse<{ status: ApiLinkStatus["status"]; download_count: number; expires_at_ms: number }>(
    await fetch(apiUrl(`/api/links/${encodeURIComponent(id)}/status`)),
  );
  return { status: d.status, downloads: d.download_count, expiresAt: d.expires_at_ms };
}

export interface RemoteActivity { kind: "shared" | "downloaded" | "revoked"; at: number }

export async function getRemoteLinkActivity(id: string): Promise<RemoteActivity[]> {
  const d = await parse<{ activity: { action: string; status: string; timestamp_ms: number }[] }>(
    await fetch(apiUrl(`/api/links/${encodeURIComponent(id)}/activity`), { headers: authHeaders(id) }),
  );
  const out: RemoteActivity[] = [];
  for (const a of d.activity) {
    if (a.action === "upload") out.push({ kind: "shared", at: a.timestamp_ms });
    else if (a.action === "download" && a.status === "success") out.push({ kind: "downloaded", at: a.timestamp_ms });
    else if (a.action === "revoke") out.push({ kind: "revoked", at: a.timestamp_ms });
  }
  return out;
}
