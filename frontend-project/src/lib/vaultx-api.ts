/** Flask backend API adapter. Only ciphertext and non-secret metadata cross this boundary. */
import type { ActivityKind, ExpiryChoice, ShareStatus } from "@/lib/vaultx";

export interface CiphertextUpload {
  fileName: string; // Kept for caller compatibility; NEVER sent to the server in plaintext.
  mimeType: string; // Kept for caller compatibility; NEVER sent to the server in plaintext.
  expiresAt: number;
  expiry?: ExpiryChoice | undefined;
  maxDownloads: number | null;
  selfDestruct?: boolean | undefined;
  encryptedFileName?: string | null | undefined;
  ciphertext: Blob;
  iv: string;
}

export interface UploadShareResult {
  id: string;
  fileSize: number;
  expiry: ExpiryChoice;
  expiresAt: number;
  maxDownloads: number | null;
  selfDestruct: boolean;
}

export type RemoteShareStatus = Exclude<ShareStatus, "missing">;

export interface RemoteFileMetadata {
  id: string;
  status: RemoteShareStatus;
  fileSize: number;
  createdAt: number;
  expiresAt: number;
  maxDownloads: number | null;
  downloads: number;
  remainingDownloads: number | null;
  iv: string | null;
  encryptedFileName: string | null;
}

export interface DownloadedCiphertext {
  cipherBytes: ArrayBuffer;
  iv: string | null;
}

export interface ApiLinkStatus {
  status: RemoteShareStatus;
  downloads: number;
  expiresAt: number;
  maxDownloads: number | null;
  remainingDownloads: number | null;
  fileSize: number;
  createdAt: number;
}

export interface RemoteActivity {
  kind: ActivityKind;
  status: string;
  at: number;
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
    this.name = "VaultXApiError";
  }
}

const OWNER_TOKEN_PREFIX = "vaultx:owner-token:";
const SHARE_ID_RE = /^[A-Za-z0-9_-]{22}$/;
const VALID_STATUSES = new Set<RemoteShareStatus>(["active", "expired", "revoked", "exhausted"]);
const VALID_EXPIRIES = new Set<ExpiryChoice>(["1h", "1d", "7d"]);

function validateShareId(id: string): string {
  if (!SHARE_ID_RE.test(id)) {
    throw new VaultXApiError("LINK_NOT_FOUND", "Invalid share link identifier.", 404);
  }
  return id;
}

function apiUrl(path: string): string {
  const rawBaseUrl = import.meta.env["VITE_API_BASE_URL"]?.trim();
  if (!rawBaseUrl) {
    throw new Error("The VaultX API is not configured. Set VITE_API_BASE_URL to connect.");
  }
  let parsed: URL;
  try {
    parsed = new URL(rawBaseUrl);
  } catch {
    throw new Error("VITE_API_BASE_URL must be a valid http(s) URL.");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("VITE_API_BASE_URL must use http or https.");
  }
  return `${rawBaseUrl.replace(/\/$/, "")}${path}`;
}

/**
 * Owner tokens authorize link revocation and activity log reads.
 * Trade-off: without user accounts, tokens are persisted in same-origin localStorage
 * (never mixed with encryption keys or URL fragments). Production deployments should
 * enforce a strict Content-Security-Policy on the frontend origin.
 */
function saveOwnerToken(id: string, token: string): void {
  try {
    if (typeof localStorage !== "undefined") {
      localStorage.setItem(OWNER_TOKEN_PREFIX + id, token);
    }
  } catch {
    /* storage unavailable */
  }
}

export function hasOwnerToken(id: string): boolean {
  try {
    return typeof localStorage !== "undefined" && Boolean(localStorage.getItem(OWNER_TOKEN_PREFIX + id));
  } catch {
    return false;
  }
}

export function clearOwnerToken(id: string): void {
  try {
    if (typeof localStorage !== "undefined") {
      localStorage.removeItem(OWNER_TOKEN_PREFIX + id);
    }
  } catch {
    /* storage unavailable */
  }
}

function authHeaders(id: string): Record<string, string> {
  try {
    if (typeof localStorage === "undefined") return {};
    const token = localStorage.getItem(OWNER_TOKEN_PREFIX + id);
    return token ? { Authorization: `Bearer ${token}` } : {};
  } catch {
    return {};
  }
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function requireNonEmptyString(value: unknown, field: string): string {
  if (typeof value !== "string" || !value.trim()) {
    throw new VaultXApiError("INVALID_RESPONSE", `Invalid '${field}' returned by VaultX service.`, 502);
  }
  return value;
}

function requireFiniteNumber(value: unknown, field: string): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new VaultXApiError("INVALID_RESPONSE", `Invalid '${field}' returned by VaultX service.`, 502);
  }
  return value;
}

function optionalPositiveIntOrNull(value: unknown, field: string): number | null {
  if (value === null || value === undefined) return null;
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0) {
    throw new VaultXApiError("INVALID_RESPONSE", `Invalid '${field}' returned by VaultX service.`, 502);
  }
  return value;
}

function parseStatus(value: unknown): RemoteShareStatus {
  if (typeof value !== "string" || !VALID_STATUSES.has(value as RemoteShareStatus)) {
    throw new VaultXApiError("INVALID_RESPONSE", "Invalid link status returned by VaultX service.", 502);
  }
  return value as RemoteShareStatus;
}

function isValidBase64Iv(value: string): boolean {
  try {
    const raw = atob(value.trim());
    return raw.length === 12;
  } catch {
    return false;
  }
}

async function parseEnvelope<T>(response: Response): Promise<T> {
  let body: Envelope<T> | null = null;
  try {
    body = (await response.json()) as Envelope<T>;
  } catch {
    /* non-JSON response */
  }
  if (!response.ok || !body?.success) {
    throw new VaultXApiError(
      typeof body?.error === "string" ? body.error : "REQUEST_FAILED",
      typeof body?.message === "string"
        ? body.message
        : `VaultX service request failed (${response.status}).`,
      response.status,
    );
  }
  if (!isObject(body.data)) {
    throw new VaultXApiError("INVALID_RESPONSE", "Malformed response envelope from VaultX service.", 502);
  }
  return body.data as T;
}

export async function uploadCiphertext(payload: CiphertextUpload): Promise<UploadShareResult> {
  if (!isValidBase64Iv(payload.iv)) {
    throw new VaultXApiError("INVALID_IV", "A valid 12-byte base64 IV is required.", 400);
  }

  const body = new FormData();
  // Always use a generic multipart filename so the original name never crosses the wire.
  body.set("file", payload.ciphertext, "ciphertext.bin");
  body.set("iv", payload.iv);

  if (payload.expiry) {
    body.set("expiry", payload.expiry);
  }

  const meta: Record<string, unknown> = {
    iv: payload.iv,
    expiresAt: payload.expiresAt,
    maxDownloads: payload.maxDownloads,
  };
  if (payload.selfDestruct !== undefined) {
    meta["selfDestruct"] = payload.selfDestruct;
    body.set("self_destruct", payload.selfDestruct ? "true" : "false");
  }
  if (payload.encryptedFileName) {
    meta["encryptedFileName"] = payload.encryptedFileName;
    body.set("encrypted_filename", payload.encryptedFileName);
  }
  body.set("metadata", JSON.stringify(meta));

  const data = await parseEnvelope<Record<string, unknown>>(
    await fetch(apiUrl("/api/upload"), { method: "POST", body }),
  );

  const id = requireNonEmptyString(data["share_id"], "share_id");
  const ownerToken = requireNonEmptyString(data["owner_token"], "owner_token");
  const fileSize = requireFiniteNumber(data["file_size"], "file_size");
  const expiresAt = requireFiniteNumber(data["expires_at_ms"], "expires_at_ms");
  const expiryRaw = data["expiry"];
  if (typeof expiryRaw !== "string" || !VALID_EXPIRIES.has(expiryRaw as ExpiryChoice)) {
    throw new VaultXApiError("INVALID_RESPONSE", "Invalid 'expiry' returned by VaultX service.", 502);
  }
  const maxDownloads = optionalPositiveIntOrNull(data["max_downloads"], "max_downloads");
  const selfDestruct = Boolean(data["self_destruct"]);

  saveOwnerToken(id, ownerToken);

  return {
    id,
    fileSize,
    expiry: expiryRaw as ExpiryChoice,
    expiresAt,
    maxDownloads,
    selfDestruct,
  };
}

export async function getFileMetadata(id: string): Promise<RemoteFileMetadata> {
  const safeId = validateShareId(id);
  const data = await parseEnvelope<Record<string, unknown>>(
    await fetch(apiUrl(`/api/files/${encodeURIComponent(safeId)}`)),
  );

  const ivRaw = data["iv"];
  let iv: string | null = null;
  if (ivRaw !== null && ivRaw !== undefined) {
    if (typeof ivRaw !== "string" || !isValidBase64Iv(ivRaw)) {
      throw new VaultXApiError("INVALID_RESPONSE", "Invalid 'iv' returned by VaultX service.", 502);
    }
    iv = ivRaw;
  }

  const encNameRaw = data["encrypted_filename"];
  const encryptedFileName = typeof encNameRaw === "string" && encNameRaw.length > 0 ? encNameRaw : null;

  return {
    id: requireNonEmptyString(data["share_id"], "share_id"),
    status: parseStatus(data["status"]),
    fileSize: requireFiniteNumber(data["file_size"], "file_size"),
    createdAt: requireFiniteNumber(data["created_at_ms"], "created_at_ms"),
    expiresAt: requireFiniteNumber(data["expires_at_ms"], "expires_at_ms"),
    maxDownloads: optionalPositiveIntOrNull(data["max_downloads"], "max_downloads"),
    downloads: requireFiniteNumber(data["download_count"], "download_count"),
    remainingDownloads: optionalPositiveIntOrNull(data["remaining_downloads"], "remaining_downloads"),
    iv,
    encryptedFileName,
  };
}

export async function downloadCiphertext(id: string): Promise<DownloadedCiphertext> {
  const safeId = validateShareId(id);
  const response = await fetch(apiUrl(`/api/download/${encodeURIComponent(safeId)}`));
  if (!response.ok) {
    await parseEnvelope(response);
  }
  const headerIv = response.headers.get("X-VaultX-IV")?.trim() ?? null;
  if (headerIv !== null && !isValidBase64Iv(headerIv)) {
    throw new VaultXApiError("INVALID_RESPONSE", "Invalid 'X-VaultX-IV' header returned by server.", 502);
  }
  const cipherBytes = await response.arrayBuffer();
  return { cipherBytes, iv: headerIv };
}

export async function revokeRemoteLink(id: string): Promise<void> {
  const safeId = validateShareId(id);
  await parseEnvelope<Record<string, unknown>>(
    await fetch(apiUrl(`/api/links/${encodeURIComponent(safeId)}/revoke`), {
      method: "POST",
      headers: authHeaders(safeId),
    }),
  );
}

export async function getRemoteLinkStatus(id: string): Promise<ApiLinkStatus> {
  const safeId = validateShareId(id);
  const data = await parseEnvelope<Record<string, unknown>>(
    await fetch(apiUrl(`/api/links/${encodeURIComponent(safeId)}/status`)),
  );
  return {
    status: parseStatus(data["status"]),
    downloads: requireFiniteNumber(data["download_count"], "download_count"),
    expiresAt: requireFiniteNumber(data["expires_at_ms"], "expires_at_ms"),
    maxDownloads: optionalPositiveIntOrNull(data["max_downloads"], "max_downloads"),
    remainingDownloads: optionalPositiveIntOrNull(data["remaining_downloads"], "remaining_downloads"),
    fileSize: requireFiniteNumber(data["file_size"], "file_size"),
    createdAt: requireFiniteNumber(data["created_at_ms"], "created_at_ms"),
  };
}

export async function getRemoteLinkActivity(id: string): Promise<RemoteActivity[]> {
  const safeId = validateShareId(id);
  const data = await parseEnvelope<Record<string, unknown>>(
    await fetch(apiUrl(`/api/links/${encodeURIComponent(safeId)}/activity`), {
      headers: authHeaders(safeId),
    }),
  );
  const rawItems = data["activity"];
  if (!Array.isArray(rawItems)) {
    throw new VaultXApiError("INVALID_RESPONSE", "Invalid 'activity' returned by VaultX service.", 502);
  }
  const activities: RemoteActivity[] = [];
  for (const item of rawItems) {
    if (!isObject(item)) continue;
    const action = item["action"];
    const status = item["status"];
    const at = item["timestamp_ms"];
    if (typeof action !== "string" || typeof status !== "string" || typeof at !== "number" || !Number.isFinite(at)) {
      continue;
    }
    if (action === "upload") {
      activities.push({ kind: "shared", status, at });
    } else if (action === "download" && status === "success") {
      activities.push({ kind: "downloaded", status, at });
    } else if (action === "revoke") {
      activities.push({ kind: "revoked", status, at });
    }
  }
  return activities;
}