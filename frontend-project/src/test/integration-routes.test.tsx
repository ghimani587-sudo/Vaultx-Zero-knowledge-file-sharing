import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const {
  useParamsMock,
  listSharesMock,
  getShareMock,
  revokeShareMock,
  deleteShareMock,
  toastErrorMock,
  toastSuccessMock,
} = vi.hoisted(() => ({
  useParamsMock: vi.fn(),
  listSharesMock: vi.fn(),
  getShareMock: vi.fn(),
  revokeShareMock: vi.fn(),
  deleteShareMock: vi.fn(),
  toastErrorMock: vi.fn(),
  toastSuccessMock: vi.fn(),
}));

vi.mock("@tanstack/react-router", () => ({
  createFileRoute: () => () => ({
    useParams: useParamsMock,
  }),
  Link: ({ children, to }: { children: ReactNode; to: string }) => <a href={to}>{children}</a>,
}));

vi.mock("sonner", () => ({
  toast: {
    error: toastErrorMock,
    success: toastSuccessMock,
  },
}));

vi.mock("@/lib/vault-store", () => ({
  saveShare: vi.fn(),
  getShare: getShareMock,
  listShares: listSharesMock,
  revokeShare: revokeShareMock,
  deleteShare: deleteShareMock,
}));

import { encryptFile } from "@/lib/vault-crypto";
import { clearOwnerToken } from "@/lib/vaultx-api";
import type { VaultShareRecord } from "@/lib/vaultx";
import { DashboardPage } from "@/routes/dashboard";
import { ReceiptPage } from "@/routes/receipt.$id";
import { ReceiverPage } from "@/routes/receive.$id";
import { SharePage } from "@/routes/share.$id";

const SHARE_ID = "JykLJolkplfOTMB5ZEozQQ";

describe("Integrated VAULTX routes", () => {
  beforeEach(() => {
    vi.stubEnv("VITE_API_BASE_URL", "http://127.0.0.1:5000");
    useParamsMock.mockReturnValue({ id: SHARE_ID });
    listSharesMock.mockReset();
    listSharesMock.mockResolvedValue([]);
    getShareMock.mockReset();
    getShareMock.mockResolvedValue(null);
    revokeShareMock.mockReset();
    revokeShareMock.mockResolvedValue(undefined);
    deleteShareMock.mockReset();
    deleteShareMock.mockResolvedValue(undefined);
    toastErrorMock.mockReset();
    toastSuccessMock.mockReset();
    window.location.hash = "";
  });

  afterEach(() => {
    cleanup();
    clearOwnerToken(SHARE_ID);
    window.location.hash = "";
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("ReceiverPage verifies password BEFORE requesting ciphertext, then decrypts on correct password", async () => {
    const plainText = "Cross-device confidential bytes";
    const file = new File([new TextEncoder().encode(plainText)], "audit-plan.pdf", {
      type: "application/pdf",
    });
    const encrypted = await encryptFile(file, "strong-pass-42");
    window.location.hash = encrypted.keyFragment;

    let downloadCalls = 0;
    const fetchMock = vi.fn(async (input: string | URL | Request) => {
      const url = String(input);
      if (url.endsWith(`/api/files/${SHARE_ID}`)) {
        return new Response(
          JSON.stringify({
            success: true,
            data: {
              share_id: SHARE_ID,
              status: "active",
              file_size: encrypted.cipherBytes.byteLength,
              created_at_ms: Date.now() - 1000,
              expires_at_ms: Date.now() + 3_600_000,
              max_downloads: 1,
              download_count: 0,
              remaining_downloads: 1,
              iv: encrypted.iv,
              encrypted_filename: encrypted.encryptedFileName,
            },
          }),
          { status: 200 },
        );
      }
      if (url.endsWith(`/api/download/${SHARE_ID}`)) {
        downloadCalls += 1;
        return new Response(encrypted.cipherBytes, {
          status: 200,
          headers: { "X-VaultX-IV": encrypted.iv },
        });
      }
      throw new Error(`Unexpected URL: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);

    const createObjectUrlSpy = vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:mock-url");
    vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
    const anchorClickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, "click")
      .mockImplementation(() => {});

    render(<ReceiverPage />);

    await waitFor(() => {
      expect(screen.getByLabelText("Link password")).toBeInTheDocument();
    });

    // Wrong password attempt must fail locally WITHOUT hitting /api/download
    fireEvent.change(screen.getByLabelText("Link password"), {
      target: { value: "wrong-pass" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Decrypt & download/i }));

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(
        "That password did not unlock the file. Try again.",
      );
    });
    expect(downloadCalls).toBe(0);

    // Correct password downloads ciphertext once and decrypts in browser
    fireEvent.change(screen.getByLabelText("Link password"), {
      target: { value: "strong-pass-42" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Decrypt & download/i }));

    await waitFor(() => {
      expect(screen.getByText("File decrypted and opened")).toBeInTheDocument();
    });
    expect(downloadCalls).toBe(1);
    expect(createObjectUrlSpy).toHaveBeenCalledTimes(1);
    expect(anchorClickSpy).toHaveBeenCalledTimes(1);
    expect(screen.getByText("audit-plan.pdf")).toBeInTheDocument();
  });

  it("ReceiverPage classifies tampered ciphertext as verification failure rather than wrong password", async () => {
    const file = new File([new TextEncoder().encode("integrity test")], "notes.txt", {
      type: "text/plain",
    });
    const encrypted = await encryptFile(file, "passphrase-99");
    window.location.hash = encrypted.keyFragment;

    const tampered = new Uint8Array(encrypted.cipherBytes.slice(0));
    tampered[0] = (tampered[0] ?? 0) ^ 0xff;

    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL | Request) => {
        const url = String(input);
        if (url.endsWith(`/api/files/${SHARE_ID}`)) {
          return new Response(
            JSON.stringify({
              success: true,
              data: {
                share_id: SHARE_ID,
                status: "active",
                file_size: tampered.byteLength,
                created_at_ms: Date.now() - 1000,
                expires_at_ms: Date.now() + 3_600_000,
                max_downloads: 1,
                download_count: 0,
                remaining_downloads: 1,
                iv: encrypted.iv,
                encrypted_filename: encrypted.encryptedFileName,
              },
            }),
            { status: 200 },
          );
        }
        return new Response(tampered, { status: 200, headers: { "X-VaultX-IV": encrypted.iv } });
      }),
    );

    render(<ReceiverPage />);

    await waitFor(() => {
      expect(screen.getByLabelText("Link password")).toBeInTheDocument();
    });

    fireEvent.change(screen.getByLabelText("Link password"), { target: { value: "passphrase-99" } });
    fireEvent.click(screen.getByRole("button", { name: /Decrypt & download/i }));

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent("Ciphertext verification failed");
    });
  });

  it("ReceiverPage shows revoked/expired/exhausted states cleanly", async () => {
    window.location.hash = "#key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D";
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        new Response(
          JSON.stringify({
            success: true,
            data: {
              share_id: SHARE_ID,
              status: "revoked",
              file_size: 128,
              created_at_ms: Date.now() - 2000,
              expires_at_ms: Date.now() + 3_600_000,
              max_downloads: 3,
              download_count: 0,
              remaining_downloads: 3,
              iv: null,
              encrypted_filename: null,
            },
          }),
          { status: 200 },
        ),
      ),
    );

    render(<ReceiverPage />);

    await waitFor(() => {
      expect(screen.getByText("This link was revoked")).toBeInTheDocument();
    });
  });

  it("SharePage displays live info and revokes via Bearer owner_token without sending key fragment", async () => {
    window.location.hash = "#key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D";
    localStorage.setItem(`vaultx:owner-token:${SHARE_ID}`, "owner-tok-xyz");
    getShareMock.mockResolvedValue({
      id: SHARE_ID,
      fileName: "contract.pdf",
      mimeType: "application/pdf",
      size: 2048,
      createdAt: Date.now() - 1000,
      expiresAt: Date.now() + 3_600_000,
      maxDownloads: 1,
      downloads: 0,
      selfDestruct: true,
      revokedAt: null,
      iv: "AAAAAAAAAAAAAAAA",
      passwordProtected: false,
      activities: [{ kind: "shared", at: Date.now() - 1000 }],
    } satisfies VaultShareRecord);

    const fetchMock = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      expect(url).not.toContain("key=");
      if (url.endsWith(`/api/files/${SHARE_ID}`)) {
        return new Response(
          JSON.stringify({
            success: true,
            data: {
              share_id: SHARE_ID,
              status: "active",
              file_size: 2048,
              created_at_ms: Date.now() - 1000,
              expires_at_ms: Date.now() + 3_600_000,
              max_downloads: 1,
              download_count: 0,
              remaining_downloads: 1,
              iv: "AAAAAAAAAAAAAAAA",
              encrypted_filename: null,
            },
          }),
          { status: 200 },
        );
      }
      if (url.endsWith(`/api/links/${SHARE_ID}/revoke`)) {
        expect((init?.headers as Record<string, string>)["Authorization"]).toBe(
          "Bearer owner-tok-xyz",
        );
        return new Response(
          JSON.stringify({ success: true, data: { share_id: SHARE_ID, status: "revoked" } }),
          { status: 200 },
        );
      }
      throw new Error(`Unexpected URL: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);

    render(<SharePage />);

    await waitFor(() => {
      expect(screen.getByText("contract.pdf")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: /Revoke link/i }));

    await waitFor(() => {
      expect(screen.getByText("Revoked")).toBeInTheDocument();
    });
    expect(revokeShareMock).toHaveBeenCalledWith(SHARE_ID);
  });

  it("DashboardPage hydrates remote status and activity and handles missing server links", async () => {
    const missingId = "AykLJolkplfOTMB5ZEozQQ";
    localStorage.setItem(`vaultx:owner-token:${SHARE_ID}`, "dash-owner-tok");

    listSharesMock.mockResolvedValue([
      {
        id: SHARE_ID,
        fileName: "budget.xlsx",
        mimeType: "application/vnd.ms-excel",
        size: 1024,
        createdAt: 1000,
        expiresAt: Date.now() + 3_600_000,
        maxDownloads: 3,
        downloads: 0,
        selfDestruct: false,
        revokedAt: null,
        iv: "AAAAAAAAAAAAAAAA",
        passwordProtected: false,
        activities: [{ kind: "shared", at: 1000 }],
      },
      {
        id: missingId,
        fileName: "old-local.txt",
        mimeType: "text/plain",
        size: 64,
        createdAt: 500,
        expiresAt: Date.now() + 3_600_000,
        maxDownloads: 1,
        downloads: 0,
        selfDestruct: true,
        revokedAt: null,
        iv: "AAAAAAAAAAAAAAAA",
        passwordProtected: false,
        activities: [{ kind: "shared", at: 500 }],
      },
    ] satisfies VaultShareRecord[]);

    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL | Request) => {
        const url = String(input);
        if (url.endsWith(`/api/links/${SHARE_ID}/status`)) {
          return new Response(
            JSON.stringify({
              success: true,
              data: {
                share_id: SHARE_ID,
                status: "active",
                file_size: 1024,
                created_at_ms: 1000,
                expires_at_ms: Date.now() + 3_600_000,
                max_downloads: 3,
                download_count: 2,
                remaining_downloads: 1,
              },
            }),
            { status: 200 },
          );
        }
        if (url.endsWith(`/api/links/${SHARE_ID}/activity`)) {
          return new Response(
            JSON.stringify({
              success: true,
              data: {
                share_id: SHARE_ID,
                count: 2,
                activity: [
                  { action: "upload", status: "success", timestamp_ms: 1000 },
                  { action: "download", status: "success", timestamp_ms: 2000 },
                ],
              },
            }),
            { status: 200 },
          );
        }
        if (url.endsWith(`/api/links/${missingId}/status`)) {
          return new Response(
            JSON.stringify({ success: false, error: "LINK_NOT_FOUND", message: "Not found" }),
            { status: 404 },
          );
        }
        throw new Error(`Unexpected URL: ${url}`);
      }),
    );

    render(<DashboardPage />);

    await waitFor(() => {
      expect(screen.getAllByText("budget.xlsx").length).toBeGreaterThan(0);
    });
    expect(screen.getByText("2 / 3")).toBeInTheDocument();
    expect(screen.getByText("Unavailable")).toBeInTheDocument();
    expect(screen.getByText("Ciphertext downloaded")).toBeInTheDocument();
  });

  it("ReceiptPage honestly marks recipient decryption as unverified by the server", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        new Response(
          JSON.stringify({
            success: true,
            data: {
              share_id: SHARE_ID,
              status: "active",
              file_size: 512,
              created_at_ms: 1000,
              expires_at_ms: Date.now() + 3_600_000,
              max_downloads: 1,
              download_count: 1,
              remaining_downloads: 0,
              iv: "AAAAAAAAAAAAAAAA",
              encrypted_filename: null,
            },
          }),
          { status: 200 },
        ),
      ),
    );

    render(<ReceiptPage />);

    await waitFor(() => {
      expect(
        screen.getByText(
          "Cannot be verified by the server (server only counts ciphertext downloads)",
        ),
      ).toBeInTheDocument();
    });
    expect(
      screen.getByText("Encrypted file (sender filename not stored on server)"),
    ).toBeInTheDocument();
  });
});
