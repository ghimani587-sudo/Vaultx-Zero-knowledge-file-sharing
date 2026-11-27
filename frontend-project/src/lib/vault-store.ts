import type { VaultShareRecord } from "@/lib/vaultx";

const DATABASE_NAME = "vaultx-local-vault";
const DATABASE_VERSION = 1;
const SHARE_STORE = "shares";

/** Strip any legacy ciphertext or accidental secret properties before reading/writing IndexedDB. */
export function toMetadataOnlyRecord(raw: VaultShareRecord): VaultShareRecord {
  return {
    id: raw.id,
    fileName: raw.fileName,
    mimeType: raw.mimeType,
    size: raw.size,
    createdAt: raw.createdAt,
    expiresAt: raw.expiresAt,
    maxDownloads: raw.maxDownloads,
    downloads: raw.downloads,
    selfDestruct: raw.selfDestruct,
    revokedAt: raw.revokedAt,
    iv: raw.iv,
    passwordProtected: raw.passwordProtected,
    activities: Array.isArray(raw.activities) ? raw.activities : [],
  };
}

function openDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === "undefined") {
      reject(new Error("This browser does not support local sender index storage."));
      return;
    }
    const request = indexedDB.open(DATABASE_NAME, DATABASE_VERSION);
    request.onupgradeneeded = () => {
      const database = request.result;
      if (!database.objectStoreNames.contains(SHARE_STORE)) {
        database.createObjectStore(SHARE_STORE, { keyPath: "id" });
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error("Could not open the local vault index."));
  });
}

function writeRecord(record: VaultShareRecord): Promise<void> {
  const safeRecord = toMetadataOnlyRecord(record);
  return openDatabase().then(
    (database) =>
      new Promise((resolve, reject) => {
        const transaction = database.transaction(SHARE_STORE, "readwrite");
        transaction.objectStore(SHARE_STORE).put(safeRecord);
        transaction.oncomplete = () => {
          database.close();
          resolve();
        };
        transaction.onerror = () => {
          database.close();
          reject(transaction.error ?? new Error("Could not save share metadata locally."));
        };
        transaction.onabort = () => {
          database.close();
          reject(transaction.error ?? new Error("Saving share metadata was cancelled."));
        };
      }),
  );
}

export async function saveShare(record: VaultShareRecord): Promise<void> {
  await writeRecord(record);
}

export async function getShare(id: string): Promise<VaultShareRecord | null> {
  const database = await openDatabase();
  return new Promise((resolve, reject) => {
    const transaction = database.transaction(SHARE_STORE, "readonly");
    const request = transaction.objectStore(SHARE_STORE).get(id);
    request.onsuccess = () => {
      const raw = request.result as VaultShareRecord | undefined;
      resolve(raw ? toMetadataOnlyRecord(raw) : null);
    };
    request.onerror = () => reject(request.error ?? new Error("Could not read the local vault index."));
    transaction.oncomplete = () => database.close();
    transaction.onerror = () => database.close();
  });
}

export async function listShares(): Promise<VaultShareRecord[]> {
  const database = await openDatabase();
  return new Promise((resolve, reject) => {
    const transaction = database.transaction(SHARE_STORE, "readonly");
    const request = transaction.objectStore(SHARE_STORE).getAll();
    request.onsuccess = () => {
      const rows = (request.result as VaultShareRecord[] | undefined) ?? [];
      resolve(rows.map(toMetadataOnlyRecord));
    };
    request.onerror = () => reject(request.error ?? new Error("Could not read the local vault index."));
    transaction.oncomplete = () => database.close();
    transaction.onerror = () => database.close();
  });
}

export async function revokeShare(id: string): Promise<void> {
  const record = await getShare(id);
  if (!record || record.revokedAt !== null) return;
  await writeRecord({
    ...record,
    revokedAt: Date.now(),
    activities: [...record.activities, { kind: "revoked", at: Date.now() }],
  });
}

export async function deleteShare(id: string): Promise<void> {
  const database = await openDatabase();
  await new Promise<void>((resolve, reject) => {
    const transaction = database.transaction(SHARE_STORE, "readwrite");
    transaction.objectStore(SHARE_STORE).delete(id);
    transaction.oncomplete = () => resolve();
    transaction.onerror = () => reject(transaction.error ?? new Error("Could not remove the record."));
    transaction.onabort = () => reject(transaction.error ?? new Error("Removing the record was cancelled."));
  }).finally(() => database.close());
}