export type ExpiryChoice = "1h" | "1d" | "7d";
export type ShareStatus = "active" | "expired" | "revoked" | "exhausted" | "missing";
export type ActivityKind = "shared" | "downloaded" | "revoked";

export interface VaultActivity {
  kind: ActivityKind;
  at: number;
}

export interface VaultShareRecord {
  id: string;
  fileName: string;
  mimeType: string;
  size: number;
  createdAt: number;
  expiresAt: number;
  maxDownloads: number | null;
  downloads: number;
  selfDestruct: boolean;
  revokedAt: number | null;
  iv: string;
  passwordProtected: boolean;
  activities: VaultActivity[];
  remoteStatus?: ShareStatus | undefined;
}

export const MAX_FILE_BYTES = 25 * 1024 * 1024;

const EXPIRY_MS: Record<ExpiryChoice, number> = {
  "1h": 60 * 60 * 1000,
  "1d": 24 * 60 * 60 * 1000,
  "7d": 7 * 24 * 60 * 60 * 1000,
};

export function calculateExpiry(choice: ExpiryChoice, now = Date.now()): number {
  return now + EXPIRY_MS[choice];
}

export function getShareStatus(
  share: Pick<VaultShareRecord, "expiresAt" | "revokedAt" | "downloads" | "maxDownloads"> | null,
  now = Date.now(),
): ShareStatus {
  if (!share) return "missing";
  if (share.revokedAt !== null) return "revoked";
  if (share.expiresAt <= now) return "expired";
  if (share.maxDownloads !== null && share.downloads >= share.maxDownloads) return "exhausted";
  return "active";
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function formatDate(timestamp: number): string {
  return new Intl.DateTimeFormat("en", {
    month: "short",
    day: "numeric",
    year: "numeric",
  }).format(timestamp);
}

export function formatDateTime(timestamp: number): string {
  return new Intl.DateTimeFormat("en", {
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
  }).format(timestamp);
}

export function getFileKind(fileName: string): string {
  const extension = fileName.split(".").pop()?.toUpperCase();
  return extension && extension !== fileName.toUpperCase() ? extension : "FILE";
}

export function getExpiryLabel(expiresAt: number): string {
  const remaining = expiresAt - Date.now();
  if (remaining <= 0) return "Expired";
  if (remaining < 60 * 60 * 1000) return `Expires in ${Math.max(1, Math.ceil(remaining / 60000))} min`;
  if (remaining < 24 * 60 * 60 * 1000) return "Expires in 1 hour";
  const days = Math.ceil(remaining / (24 * 60 * 60 * 1000));
  return `Expires in ${days} day${days === 1 ? "" : "s"}`;
}