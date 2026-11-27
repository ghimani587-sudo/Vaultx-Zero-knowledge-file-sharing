export interface FileMetadataPayload {
  name: string;
  type: string;
}

export interface EncryptedPayload {
  cipherBytes: ArrayBuffer;
  iv: string;
  keyFragment: string;
  passwordProtected: boolean;
  encryptedFileName: string | null;
}

interface FragmentKey {
  key: string;
  salt: string | null;
  wrappingIv: string | null;
  passwordProtected: boolean;
}

const OPAQUE_NAME_RE = /^[A-Za-z0-9+/=_.:-]{1,1024}$/;
const MAX_METADATA_JSON_BYTES = 700; // Fits base64 + 12-byte IV + '.' comfortably inside 1024 chars

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function base64ToBytes(value: string): Uint8Array {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

function asBufferSource(bytes: Uint8Array): ArrayBuffer {
  const copy = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(copy).set(bytes);
  return copy;
}

export async function readBlobBytes(blob: Blob): Promise<ArrayBuffer> {
  if (typeof blob.arrayBuffer === "function") {
    return blob.arrayBuffer();
  }
  if (typeof FileReader === "undefined") {
    throw new Error("This environment cannot read encrypted file bytes.");
  }
  return new Promise<ArrayBuffer>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      if (reader.result instanceof ArrayBuffer) {
        resolve(reader.result);
      } else {
        reject(new Error("Could not read file bytes as an ArrayBuffer."));
      }
    };
    reader.onerror = () => {
      reject(reader.error ?? new Error("Could not read file bytes."));
    };
    reader.onabort = () => {
      reject(new Error("Reading file bytes was aborted."));
    };
    reader.readAsArrayBuffer(blob);
  });
}

function sanitizeFileName(rawName: string): string {
  const cleaned = rawName.replace(/[\u0000-\u001f\u007f\\/]+/g, "_").trim();
  return cleaned || "decrypted-file";
}

function fitMetadataJson(meta: FileMetadataPayload): Uint8Array {
  const encoder = new TextEncoder();
  const safeType = meta.type.trim().slice(0, 128) || "application/octet-stream";
  let name = sanitizeFileName(meta.name);
  let encoded = encoder.encode(JSON.stringify({ name, type: safeType }));

  if (encoded.byteLength <= MAX_METADATA_JSON_BYTES) return encoded;

  // Preserve extension when truncating unusually long filenames so backend's 1024-char cap holds.
  const dot = name.lastIndexOf(".");
  const ext = dot > 0 && name.length - dot <= 16 ? name.slice(dot) : "";
  const stem = ext ? name.slice(0, dot) : name;
  let maxChars = Math.min(stem.length, 240);
  while (maxChars > 0) {
    name = `${stem.slice(0, maxChars)}${ext}`;
    encoded = encoder.encode(JSON.stringify({ name, type: safeType }));
    if (encoded.byteLength <= MAX_METADATA_JSON_BYTES) return encoded;
    maxChars = Math.floor(maxChars * 0.75);
  }

  return encoder.encode(JSON.stringify({ name: "decrypted-file", type: safeType }));
}

export function buildKeyFragment(
  rawKey: Uint8Array,
  protection?: { salt: Uint8Array; wrappingIv: Uint8Array },
): string {
  const params = new URLSearchParams();
  params.set("key", bytesToBase64(rawKey));
  if (protection) {
    params.set("salt", bytesToBase64(protection.salt));
    params.set("wrapiv", bytesToBase64(protection.wrappingIv));
    params.set("protected", "1");
  }
  return `#${params.toString()}`;
}

function readKeyFragment(hash: string): FragmentKey | null {
  const params = new URLSearchParams(hash.startsWith("#") ? hash.slice(1) : hash);
  const key = params.get("key");
  if (!key) return null;
  const passwordProtected = params.get("protected") === "1";
  const salt = params.get("salt");
  const wrappingIv = params.get("wrapiv");
  if (passwordProtected && (!salt || !wrappingIv)) return null;
  return { key, salt, wrappingIv, passwordProtected };
}

export function hasKeyFragment(hash: string): boolean {
  return readKeyFragment(hash) !== null;
}

export function isPasswordProtectedFragment(hash: string): boolean {
  return readKeyFragment(hash)?.passwordProtected === true;
}

async function deriveWrappingKey(password: string, salt: Uint8Array): Promise<CryptoKey> {
  const passwordKey = await crypto.subtle.importKey(
    "raw",
    asBufferSource(new TextEncoder().encode(password)),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: asBufferSource(salt), iterations: 250_000, hash: "SHA-256" },
    passwordKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function encryptMetadataWithKey(
  contentKey: CryptoKey,
  metadata: FileMetadataPayload,
): Promise<string> {
  const metaIv = crypto.getRandomValues(new Uint8Array(12));
  const plainBytes = fitMetadataJson(metadata);
  const encrypted = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: asBufferSource(metaIv) },
      contentKey,
      asBufferSource(plainBytes),
    ),
  );
  const opaque = `${bytesToBase64(metaIv)}.${bytesToBase64(encrypted)}`;
  if (!OPAQUE_NAME_RE.test(opaque)) {
    throw new Error("INVALID_ENCRYPTED_METADATA");
  }
  return opaque;
}

export async function decryptMetadataWithKey(
  encryptedFileName: string,
  contentKey: CryptoKey,
): Promise<FileMetadataPayload> {
  if (!OPAQUE_NAME_RE.test(encryptedFileName)) {
    throw new Error("INVALID_METADATA");
  }
  const parts = encryptedFileName.split(".");
  const ivPart = parts[0];
  const cipherPart = parts[1];
  if (parts.length !== 2 || !ivPart || !cipherPart) {
    throw new Error("INVALID_METADATA");
  }

  let ivBytes: Uint8Array;
  let cipherBytes: Uint8Array;
  try {
    ivBytes = base64ToBytes(ivPart);
    cipherBytes = base64ToBytes(cipherPart);
  } catch {
    throw new Error("INVALID_METADATA");
  }
  if (ivBytes.byteLength !== 12 || cipherBytes.byteLength < 16) {
    throw new Error("INVALID_METADATA");
  }

  try {
    const decrypted = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: asBufferSource(ivBytes) },
      contentKey,
      asBufferSource(cipherBytes),
    );
    const parsed = JSON.parse(new TextDecoder().decode(decrypted)) as {
      name?: unknown;
      type?: unknown;
    };
    if (typeof parsed.name !== "string" || !parsed.name.trim()) {
      throw new Error("INVALID_METADATA");
    }
    const type =
      typeof parsed.type === "string" && parsed.type.trim()
        ? parsed.type.trim()
        : "application/octet-stream";
    return { name: sanitizeFileName(parsed.name), type };
  } catch {
    throw new Error("DECRYPT_FAILED");
  }
}

export async function unwrapContentKey(hash: string, password?: string): Promise<CryptoKey> {
  const fragment = readKeyFragment(hash);
  if (!fragment) throw new Error("INVALID_KEY");

  let rawKey: Uint8Array;
  try {
    rawKey = base64ToBytes(fragment.key);
  } catch {
    throw new Error("INVALID_KEY");
  }

  try {
    if (fragment.passwordProtected) {
      if (!password) throw new Error("PASSWORD_REQUIRED");
      if (!fragment.salt || !fragment.wrappingIv) throw new Error("INVALID_KEY");
      try {
        const wrappingKey = await deriveWrappingKey(password, base64ToBytes(fragment.salt));
        const unwrapped = await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: asBufferSource(base64ToBytes(fragment.wrappingIv)) },
          wrappingKey,
          asBufferSource(rawKey),
        );
        rawKey.fill(0);
        rawKey = new Uint8Array(unwrapped);
      } catch (err) {
        if (err instanceof Error && err.message === "PASSWORD_REQUIRED") throw err;
        throw new Error("PASSWORD_INVALID");
      }
    }

    if (rawKey.byteLength !== 32) {
      throw new Error("INVALID_KEY");
    }
    return await crypto.subtle.importKey("raw", asBufferSource(rawKey), "AES-GCM", false, [
      "decrypt",
    ]);
  } finally {
    rawKey.fill(0);
  }
}

export async function decryptMetadata(
  encryptedFileName: string,
  hash: string,
  password?: string,
): Promise<FileMetadataPayload> {
  const contentKey = await unwrapContentKey(hash, password);
  return decryptMetadataWithKey(encryptedFileName, contentKey);
}

export async function decryptWithKey(
  contentKey: CryptoKey,
  cipherBytes: ArrayBuffer,
  iv: string,
): Promise<ArrayBuffer> {
  let ivBytes: Uint8Array;
  try {
    ivBytes = base64ToBytes(iv);
  } catch {
    throw new Error("DECRYPT_FAILED");
  }
  if (ivBytes.byteLength !== 12) {
    throw new Error("DECRYPT_FAILED");
  }
  try {
    return await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: asBufferSource(ivBytes) },
      contentKey,
      cipherBytes,
    );
  } catch {
    throw new Error("DECRYPT_FAILED");
  }
}

export async function encryptFile(
  file: Blob,
  password?: string,
  metadata?: Partial<FileMetadataPayload>,
): Promise<EncryptedPayload> {
  const contentKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, [
    "encrypt",
    "decrypt",
  ]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipherBytes = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: asBufferSource(iv) },
    contentKey,
    await readBlobBytes(file),
  );

  const fileName = metadata?.name ?? (file instanceof File ? file.name : undefined);
  const mimeType = metadata?.type ?? (file instanceof File ? file.type : undefined);
  const encryptedFileName = fileName
    ? await encryptMetadataWithKey(contentKey, {
        name: fileName,
        type: mimeType || "application/octet-stream",
      })
    : null;

  const rawKey = new Uint8Array(await crypto.subtle.exportKey("raw", contentKey));
  let keyFragment: string;

  try {
    if (password) {
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const wrappingIv = crypto.getRandomValues(new Uint8Array(12));
      const wrappingKey = await deriveWrappingKey(password, salt);
      const wrappedKey = new Uint8Array(
        await crypto.subtle.encrypt(
          { name: "AES-GCM", iv: asBufferSource(wrappingIv) },
          wrappingKey,
          asBufferSource(rawKey),
        ),
      );
      keyFragment = buildKeyFragment(wrappedKey, { salt, wrappingIv });
      wrappedKey.fill(0);
    } else {
      keyFragment = buildKeyFragment(rawKey);
    }
  } finally {
    rawKey.fill(0);
  }

  return {
    cipherBytes,
    iv: bytesToBase64(iv),
    keyFragment,
    passwordProtected: Boolean(password),
    encryptedFileName,
  };
}

export async function decryptFile(
  share: { iv: string; cipherBytes: ArrayBuffer },
  hash: string,
  password?: string,
): Promise<ArrayBuffer> {
  const contentKey = await unwrapContentKey(hash, password);
  return decryptWithKey(contentKey, share.cipherBytes, share.iv);
}