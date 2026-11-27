import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { navigateMock, saveShareMock, toastErrorMock } = vi.hoisted(() => ({
  navigateMock: vi.fn(),
  saveShareMock: vi.fn(),
  toastErrorMock: vi.fn(),
}));

vi.mock("@tanstack/react-router", () => ({
  createFileRoute: () => () => ({}),
  Link: ({ children, to }: { children: ReactNode; to: string }) => <a href={to}>{children}</a>,
  useNavigate: () => navigateMock,
}));

vi.mock("sonner", () => ({
  toast: {
    error: toastErrorMock,
    success: vi.fn(),
  },
}));

vi.mock("@/lib/vault-store", () => ({
  saveShare: saveShareMock,
}));

import { decryptMetadata, readBlobBytes } from "@/lib/vault-crypto";
import { clearOwnerToken, hasOwnerToken } from "@/lib/vaultx-api";
import { UploadPage } from "@/routes/upload";

describe("UploadPage Flask integration", () => {
  const SHARE_ID = "JykLJolkplfOTMB5ZEozQQ";

  beforeEach(() => {
    vi.stubEnv("VITE_API_BASE_URL", "http://127.0.0.1:5000");
    navigateMock.mockReset();
    navigateMock.mockResolvedValue(undefined);
    saveShareMock.mockReset();
    saveShareMock.mockResolvedValue(undefined);
    toastErrorMock.mockReset();
  });

  afterEach(() => {
    cleanup();
    clearOwnerToken(SHARE_ID);
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
  });

  it("encrypts file and metadata locally, sends zero plaintext secrets, saves sender metadata without keys/ciphertext, and navigates with key fragment", async () => {
    let capturedForm: FormData | null = null;
    const fetchMock = vi.fn(async (_url: string | URL | Request, init?: RequestInit) => {
      capturedForm = init?.body as FormData;
      return new Response(
        JSON.stringify({
          success: true,
          message: "File uploaded",
          data: {
            share_id: SHARE_ID,
            owner_token: "owner-token-secret",
            file_size: 42,
            expiry: "1d",
            expires_at_ms: 1_900_000_000_000,
            max_downloads: 3,
            self_destruct: false,
          },
        }),
        { status: 201, headers: { "Content-Type": "application/json" } },
      );
    });
    vi.stubGlobal("fetch", fetchMock);

    render(<UploadPage />);

    const fileInput = screen.getByLabelText("Choose a file to encrypt") as HTMLInputElement;
    const secretText = "CONFIDENTIAL_BOARD_PAYLOAD";
    const file = new File([new TextEncoder().encode(secretText)], "secret-merger.pdf", {
      type: "application/pdf",
    });
    fireEvent.change(fileInput, { target: { files: [file] } });

    const passwordSwitch = screen.getByRole("switch", { name: "Password protection" });
    fireEvent.click(passwordSwitch);
    const passwordInput = screen.getByLabelText("Link password");
    fireEvent.change(passwordInput, { target: { value: "correct-passphrase-123" } });

    fireEvent.click(screen.getByRole("button", { name: /Encrypt & create link/i }));

    await waitFor(() => {
      expect(navigateMock).toHaveBeenCalledTimes(1);
    });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(capturedForm).not.toBeNull();

    // Verify no plaintext filename, MIME type, password, or encryption key is sent
    const uploadedBlob = capturedForm!.get("file") as File;
    expect(uploadedBlob.name).toBe("ciphertext.bin");
    const uploadedBytes = new TextDecoder().decode(await readBlobBytes(uploadedBlob));
    expect(uploadedBytes).not.toContain(secretText);

    const metadataRaw = String(capturedForm!.get("metadata"));
    expect(metadataRaw).not.toContain("secret-merger");
    expect(metadataRaw).not.toContain("application/pdf");
    expect(metadataRaw).not.toContain("correct-passphrase-123");
    expect(capturedForm!.get("password")).toBeNull();
    expect(capturedForm!.get("key")).toBeNull();
    expect(capturedForm!.get("expiry")).toBe("1d");

    // Owner token is stored separately; sender index has no keys, passwords, or ciphertext bytes
    expect(hasOwnerToken(SHARE_ID)).toBe(true);
    expect(saveShareMock).toHaveBeenCalledTimes(1);
    const saved = saveShareMock.mock.calls[0]?.[0] as Record<string, unknown>;
    expect(saved["id"]).toBe(SHARE_ID);
    expect("cipherBytes" in saved).toBe(false);
    expect(JSON.stringify(saved)).not.toContain("correct-passphrase-123");
    expect(JSON.stringify(saved)).not.toContain("owner-token-secret");

    // Navigation includes the URL fragment key and decrypts the opaque filename with the password
    const navCall = navigateMock.mock.calls[0]?.[0] as {
      to: string;
      params: { id: string };
      hash: string;
    };
    expect(navCall.to).toBe("/share/$id");
    expect(navCall.params.id).toBe(SHARE_ID);
    expect(navCall.hash).toContain("protected=1");
    expect(localStorage.getItem(`vaultx:owner-token:${SHARE_ID}`)).toBe("owner-token-secret");

    const encFilename = String(capturedForm!.get("encrypted_filename"));
    const decodedMeta = await decryptMetadata(
      encFilename,
      `#${navCall.hash}`,
      "correct-passphrase-123",
    );
    expect(decodedMeta).toEqual({ name: "secret-merger.pdf", type: "application/pdf" });
  });

  it("enforces maxDownloads = 1 in UI and request when self-destruct is enabled", async () => {
    let capturedForm: FormData | null = null;
    const fetchMock = vi.fn(async (_url: string | URL | Request, init?: RequestInit) => {
      capturedForm = init?.body as FormData;
      return new Response(
        JSON.stringify({
          success: true,
          data: {
            share_id: SHARE_ID,
            owner_token: "owner-token-sd",
            file_size: 32,
            expiry: "1d",
            expires_at_ms: 1_900_000_000_000,
            max_downloads: 1,
            self_destruct: true,
          },
        }),
        { status: 201 },
      );
    });
    vi.stubGlobal("fetch", fetchMock);

    render(<UploadPage />);

    const fileInput = screen.getByLabelText("Choose a file to encrypt") as HTMLInputElement;
    fireEvent.change(fileInput, {
      target: { files: [new File([new Uint8Array(32)], "one-time.txt", { type: "text/plain" })] },
    });

    const sdSwitch = screen.getByRole("switch", { name: "Self-destruct after download" });
    fireEvent.click(sdSwitch);

    expect(screen.getByText("Self-destruct locks maximum downloads to 1.")).toBeInTheDocument();
    const downloadsTrigger = screen.getByRole("combobox", { name: "Maximum downloads" });
    expect(downloadsTrigger).toBeDisabled();

    fireEvent.click(screen.getByRole("button", { name: /Encrypt & create link/i }));

    await waitFor(() => {
      expect(navigateMock).toHaveBeenCalledTimes(1);
    });

    const meta = JSON.parse(String(capturedForm!.get("metadata"))) as Record<string, unknown>;
    expect(meta["maxDownloads"]).toBe(1);
    expect(meta["selfDestruct"]).toBe(true);
    expect(capturedForm!.get("self_destruct")).toBe("true");
  });

  it("shows a useful error and does not save or navigate when backend upload fails", async () => {
    const fetchMock = vi.fn(async () =>
      new Response(
        JSON.stringify({
          success: false,
          error: "FILE_TOO_LARGE",
          message: "The encrypted file exceeds the upload size limit",
        }),
        { status: 413, headers: { "Content-Type": "application/json" } },
      ),
    );
    vi.stubGlobal("fetch", fetchMock);

    render(<UploadPage />);

    const fileInput = screen.getByLabelText("Choose a file to encrypt") as HTMLInputElement;
    fireEvent.change(fileInput, {
      target: { files: [new File([new Uint8Array(64)], "doc.pdf", { type: "application/pdf" })] },
    });

    fireEvent.click(screen.getByRole("button", { name: /Encrypt & create link/i }));

    await waitFor(() => {
      expect(toastErrorMock).toHaveBeenCalledWith(
        "The encrypted file exceeds the upload size limit",
      );
    });

    expect(saveShareMock).not.toHaveBeenCalled();
    expect(navigateMock).not.toHaveBeenCalled();
    expect(hasOwnerToken(SHARE_ID)).toBe(false);
  });
});
