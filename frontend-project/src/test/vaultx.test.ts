import { afterEach, describe, expect, it, vi } from "vitest";

import {
  buildKeyFragment,
  decryptFile,
  decryptMetadata,
  decryptMetadataWithKey,
  decryptWithKey,
  encryptFile,
  isPasswordProtectedFragment,
  readBlobBytes,
  unwrapContentKey,
} from "@/lib/vault-crypto";
import {
  clearOwnerToken,
  downloadCiphertext,
  getFileMetadata,
  getRemoteLinkActivity,
  getRemoteLinkStatus,
  hasOwnerToken,
  revokeRemoteLink,
  uploadCiphertext,
  VaultXApiError,
} from "@/lib/vaultx-api";
import { toMetadataOnlyRecord } from "@/lib/vault-store";
import { calculateExpiry, getShareStatus, type VaultShareRecord } from "@/lib/vaultx";

function share(overrides: Partial<VaultShareRecord> = {}): Pick<
  VaultShareRecord,
  "expiresAt" | "revokedAt" | "downloads" | "maxDownloads"
> {
  return {
    expiresAt: 10_000,
    revokedAt: null,
    downloads: 0,
    maxDownloads: 3,
    ...overrides,
  };
}

describe("VaultX sharing rules", () => {
  it("sets 1-hour expiry from the chosen creation time", () => {
    expect(calculateExpiry("1h", 1_000)).toBe(3_601_000);
  });

  it("sets 7-day expiry from the chosen creation time", () => {
    expect(calculateExpiry("7d", 1_000)).toBe(604_801_000);
  });

  it("stops a link after its configured download limit", () => {
    expect(getShareStatus(share({ downloads: 2, maxDownloads: 3 }), 9_999)).toBe("active");
    expect(getShareStatus(share({ downloads: 3, maxDownloads: 3 }), 9_999)).toBe("exhausted");
  });

  it("stops expired and revoked links before allowing access", () => {
    expect(getShareStatus(share(), 10_000)).toBe("expired");
    expect(getShareStatus(share({ revokedAt: 5_000 }), 1_000)).toBe("revoked");
  });

  it("puts the key in a URL fragment, never in its query string", () => {
    const fragment = buildKeyFragment(new Uint8Array([1, 2, 3, 4]));
    const link = new URL(`https://vaultx.example/receive/test${fragment}`);
    expect(link.searchParams.has("key")).toBe(false);
    expect(new URLSearchParams(link.hash.slice(1)).has("key")).toBe(true);
  });
});

describe("VaultX client-side metadata & password unwrapping", () => {
  it("reads identical bytes whether blob.arrayBuffer() or FileReader fallback is used", async () => {
    const raw = new Uint8Array([10, 20, 30, 40, 255]);
    const jsdomFile = new File([raw], "sample.bin", { type: "application/octet-stream" });
    const withNative = new File([raw], "sample.bin", { type: "application/octet-stream" });
    Object.defineProperty(withNative, "arrayBuffer", {
      value: async () => raw.buffer.slice(0),
    });

    const fallbackBytes = new Uint8Array(await readBlobBytes(jsdomFile));
    const directBytes = new Uint8Array(await readBlobBytes(withNative));
    expect(fallbackBytes).toEqual(raw);
    expect(directBytes).toEqual(raw);
  });

  it("encrypts and decrypts file bytes and filename/MIME metadata with independent IVs", async () => {
    const plain = new TextEncoder().encode("top secret payload");
    const file = new File([plain], "board-report.pdf", { type: "application/pdf" });
    const encrypted = await encryptFile(file);

    expect(encrypted.encryptedFileName).toBeTruthy();
    expect(encrypted.encryptedFileName).toMatch(/^[A-Za-z0-9+/=_.:-]{1,1024}$/);
    expect(encrypted.encryptedFileName?.split(".")[0]).not.toBe(encrypted.iv);
    expect(encrypted.encryptedFileName).not.toContain("board-report");
    expect(isPasswordProtectedFragment(encrypted.keyFragment)).toBe(false);

    const key = await unwrapContentKey(encrypted.keyFragment);
    const meta = await decryptMetadataWithKey(encrypted.encryptedFileName!, key);
    expect(meta).toEqual({ name: "board-report.pdf", type: "application/pdf" });

    const decrypted = await decryptWithKey(key, encrypted.cipherBytes, encrypted.iv);
    expect(Array.from(new Uint8Array(decrypted))).toEqual(Array.from(plain));
  });

  it("caps long filenames to fit the backend 1024-char opaque metadata limit", async () => {
    const longName = `${"a".repeat(900)}.txt`;
    const file = new File([new Uint8Array(32)], longName, { type: "text/plain" });
    const encrypted = await encryptFile(file);
    expect(encrypted.encryptedFileName).toMatch(/^[A-Za-z0-9+/=_.:-]{1,1024}$/);

    const meta = await decryptMetadata(encrypted.encryptedFileName!, encrypted.keyFragment);
    expect(meta.name.endsWith(".txt")).toBe(true);
    expect(meta.type).toBe("text/plain");
  });

  it("verifies password via unwrapContentKey before download and separates wrong password from tampered ciphertext", async () => {
    const plain = new TextEncoder().encode("password-protected content");
    const file = new File([plain], "keys.txt", { type: "text/plain" });
    const encrypted = await encryptFile(file, "correct-horse-battery");

    expect(isPasswordProtectedFragment(encrypted.keyFragment)).toBe(true);
    await expect(unwrapContentKey(encrypted.keyFragment)).rejects.toThrow("PASSWORD_REQUIRED");
    await expect(unwrapContentKey(encrypted.keyFragment, "wrong-password")).rejects.toThrow(
      "PASSWORD_INVALID",
    );

    const key = await unwrapContentKey(encrypted.keyFragment, "correct-horse-battery");
    const tampered = new Uint8Array(encrypted.cipherBytes.slice(0));
    tampered[0] = (tampered[0] ?? 0) ^ 0xff;

    await expect(
      decryptFile({ iv: encrypted.iv, cipherBytes: tampered.buffer }, encrypted.keyFragment, "correct-horse-battery"),
    ).rejects.toThrow("DECRYPT_FAILED");

    const ok = await decryptWithKey(key, encrypted.cipherBytes, encrypted.iv);
    expect(Array.from(new Uint8Array(ok))).toEqual(Array.from(plain));
  });
});

describe("VaultX Flask API adapter", () => {
  const SHARE_ID = "JykLJolkplfOTMB5ZEozQQ";
  const IV = "AAAAAAAAAAAAAAAA";

  afterEach(() => {
    clearOwnerToken(SHARE_ID);
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
  });

  it("uploads ciphertext with generic filename, omits plaintext name/MIME/key, and saves owner token separately", async () => {
    vi.stubEnv("VITE_API_BASE_URL", "http://127.0.0.1:5000");
    let capturedBody: FormData | null = null;
    const fetchMock = vi.fn(async (_url: string | URL | Request, init?: RequestInit) => {
      capturedBody = init?.body as FormData;
      return new Response(
        JSON.stringify({
          success: true,
          message: "File uploaded",
          data: {
            share_id: SHARE_ID,
            owner_token: "owner-secret-token",
            file_size: 64,
            expiry: "1h",
            expires_at_ms: 1_800_000_000_000,
            max_downloads: 1,
            self_destruct: true,
          },
        }),
        { status: 201, headers: { "Content-Type": "application/json" } },
      );
    });
    vi.stubGlobal("fetch", fetchMock);

    const res = await uploadCiphertext({
      fileName: "secret-plan.pdf",
      mimeType: "application/pdf",
      expiresAt: Date.now() + 3_600_000,
      expiry: "1h",
      maxDownloads: 3,
      selfDestruct: true,
      encryptedFileName: "Zm9vYmFy.AAAAAAAAAAAAAAAA",
      ciphertext: new Blob([new Uint8Array(64)]),
      iv: IV,
    });

    expect(res.id).toBe(SHARE_ID);
    expect(res.maxDownloads).toBe(1);
    expect(res.selfDestruct).toBe(true);
    expect(hasOwnerToken(SHARE_ID)).toBe(true);

    const sentFile = capturedBody!.get("file") as File;
    expect(sentFile.name).toBe("ciphertext.bin");
    const sentMeta = String(capturedBody!.get("metadata"));
    expect(sentMeta).not.toContain("secret-plan");
    expect(sentMeta).not.toContain("application/pdf");
    expect(capturedBody!.get("expiry")).toBe("1h");
    expect(capturedBody!.get("self_destruct")).toBe("true");
    expect(capturedBody!.get("encrypted_filename")).toBe("Zm9vYmFy.AAAAAAAAAAAAAAAA");
  });

  it("reads metadata, extracts X-VaultX-IV on download, maps status/activity, and authenticates revoke", async () => {
    vi.stubEnv("VITE_API_BASE_URL", "http://127.0.0.1:5000");
    localStorage.setItem(`vaultx:owner-token:${SHARE_ID}`, "tok-123");

    const fetchMock = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith(`/api/files/${SHARE_ID}`)) {
        return new Response(
          JSON.stringify({
            success: true,
            data: {
              share_id: SHARE_ID,
              status: "active",
              file_size: 128,
              created_at_ms: 1000,
              expires_at_ms: 2000,
              max_downloads: 2,
              download_count: 1,
              remaining_downloads: 1,
              iv: IV,
              encrypted_filename: "Zm9vYmFy.AAAAAAAAAAAAAAAA",
            },
          }),
          { status: 200 },
        );
      }
      if (url.endsWith(`/api/download/${SHARE_ID}`)) {
        return new Response(new Uint8Array([1, 2, 3, 4]), {
          status: 200,
          headers: { "X-VaultX-IV": IV },
        });
      }
      if (url.endsWith(`/api/links/${SHARE_ID}/status`)) {
        return new Response(
          JSON.stringify({
            success: true,
            data: {
              share_id: SHARE_ID,
              status: "active",
              file_size: 128,
              created_at_ms: 1000,
              expires_at_ms: 2000,
              max_downloads: 2,
              download_count: 1,
              remaining_downloads: 1,
            },
          }),
          { status: 200 },
        );
      }
      if (url.endsWith(`/api/links/${SHARE_ID}/activity`)) {
        expect((init?.headers as Record<string, string>)["Authorization"]).toBe("Bearer tok-123");
        return new Response(
          JSON.stringify({
            success: true,
            data: {
              share_id: SHARE_ID,
              count: 2,
              activity: [
                { action: "upload", status: "success", timestamp_ms: 1000 },
                { action: "download", status: "success", timestamp_ms: 1500 },
              ],
            },
          }),
          { status: 200 },
        );
      }
      if (url.endsWith(`/api/links/${SHARE_ID}/revoke`)) {
        expect((init?.headers as Record<string, string>)["Authorization"]).toBe("Bearer tok-123");
        return new Response(
          JSON.stringify({ success: true, data: { share_id: SHARE_ID, status: "revoked" } }),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify({ success: false, error: "LINK_EXPIRED", message: "This link has expired" }),
        { status: 410 },
      );
    });
    vi.stubGlobal("fetch", fetchMock);

    const meta = await getFileMetadata(SHARE_ID);
    expect(meta.iv).toBe(IV);
    expect(meta.encryptedFileName).toBe("Zm9vYmFy.AAAAAAAAAAAAAAAA");

    const dl = await downloadCiphertext(SHARE_ID);
    expect(dl.iv).toBe(IV);
    expect(new Uint8Array(dl.cipherBytes)).toEqual(new Uint8Array([1, 2, 3, 4]));

    const status = await getRemoteLinkStatus(SHARE_ID);
    expect(status.downloads).toBe(1);
    expect(status.expiresAt).toBe(2000);

    const activity = await getRemoteLinkActivity(SHARE_ID);
    expect(activity).toEqual([
      { kind: "shared", status: "success", at: 1000 },
      { kind: "downloaded", status: "success", at: 1500 },
    ]);

    await expect(revokeRemoteLink(SHARE_ID)).resolves.toBeUndefined();
    await expect(getFileMetadata("bad-id")).rejects.toBeInstanceOf(VaultXApiError);
  });
});

describe("VaultX metadata-only sender store", () => {
  it("strips ciphertext, passwords, keys, and owner tokens from local sender records", () => {
    const dirty = {
      id: "JykLJolkplfOTMB5ZEozQQ",
      fileName: "plan.pdf",
      mimeType: "application/pdf",
      size: 1200,
      createdAt: 1000,
      expiresAt: 2000,
      maxDownloads: 1,
      downloads: 0,
      selfDestruct: true,
      revokedAt: null,
      iv: "AAAAAAAAAAAAAAAA",
      passwordProtected: true,
      activities: [{ kind: "shared" as const, at: 1000 }],
      cipherBytes: new ArrayBuffer(128),
      keyFragment: "#key=secret",
      password: "do-not-store-password",
      ownerToken: "do-not-store-token",
    };

    const sanitized = toMetadataOnlyRecord(dirty as VaultShareRecord) as unknown as Record<string, unknown>;
    expect("cipherBytes" in sanitized).toBe(false);
    expect("keyFragment" in sanitized).toBe(false);
    expect("password" in sanitized).toBe(false);
    expect("ownerToken" in sanitized).toBe(false);
    expect(sanitized["fileName"]).toBe("plan.pdf");
  });
});