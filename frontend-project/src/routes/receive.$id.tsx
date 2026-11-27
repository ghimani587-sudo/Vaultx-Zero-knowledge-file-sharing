import { createFileRoute, Link } from "@tanstack/react-router";
import { ArrowDownToLine, ArrowLeft, Check, FileKey2, LockKeyhole, ShieldAlert, ShieldCheck } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { VaultxLogo } from "@/components/vaultx/shared";
import {
  decryptMetadataWithKey,
  decryptWithKey,
  hasKeyFragment,
  isPasswordProtectedFragment,
  unwrapContentKey,
} from "@/lib/vault-crypto";
import {
  downloadCiphertext,
  getFileMetadata,
  VaultXApiError,
  type DownloadedCiphertext,
  type RemoteFileMetadata,
} from "@/lib/vaultx-api";
import { formatBytes, getExpiryLabel, type ShareStatus } from "@/lib/vaultx";

export const Route = createFileRoute("/receive/$id")({
  head: () => ({
    meta: [
      { title: "Receive a private file — VAULTX" },
      { name: "description", content: "Open a VAULTX share and decrypt the file in your browser using the key from the private link fragment." },
      { property: "og:title", content: "Receive a private file — VAULTX" },
      { property: "og:description", content: "Decrypt a shared file locally in your browser." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: ReceiverPage,
});

type ReceiverState = "loading" | "ready" | "decrypting" | "done" | ShareStatus;

function mapApiErrorToStatus(error: unknown): ShareStatus {
  if (error instanceof VaultXApiError) {
    if (error.code === "LINK_EXPIRED") return "expired";
    if (error.code === "LINK_REVOKED") return "revoked";
    if (error.code === "DOWNLOAD_LIMIT_REACHED") return "exhausted";
  }
  return "missing";
}

export function ReceiverPage() {
  const { id } = Route.useParams();
  const [meta, setMeta] = useState<RemoteFileMetadata | null>(null);
  const [fileName, setFileName] = useState("Encrypted file");
  const [mimeType, setMimeType] = useState("application/octet-stream");
  const [passwordProtected, setPasswordProtected] = useState(false);
  const [state, setState] = useState<ReceiverState>("loading");
  const [linkHash, setLinkHash] = useState("");
  const [password, setPassword] = useState("");
  const [passwordError, setPasswordError] = useState("");
  const [downloadError, setDownloadError] = useState("");
  const cachedDownload = useRef<DownloadedCiphertext | null>(null);

  useEffect(() => {
    let active = true;
    cachedDownload.current = null;

    const load = async () => {
      const hash = window.location.hash;
      if (!hasKeyFragment(hash)) {
        if (active) setState("missing");
        return;
      }
      const isProtected = isPasswordProtectedFragment(hash);
      if (active) {
        setLinkHash(hash);
        setPasswordProtected(isProtected);
      }

      try {
        const remote = await getFileMetadata(id);
        if (!active) return;
        setMeta(remote);

        if (remote.status !== "active") {
          setState(remote.status);
          return;
        }
        if (!remote.iv) {
          setState("missing");
          return;
        }

        if (isProtected) {
          setFileName("Password-protected file");
        } else if (remote.encryptedFileName) {
          try {
            const key = await unwrapContentKey(hash);
            const decryptedMeta = await decryptMetadataWithKey(remote.encryptedFileName, key);
            if (!active) return;
            setFileName(decryptedMeta.name);
            setMimeType(decryptedMeta.type);
          } catch {
            if (!active) return;
            setState("missing");
            return;
          }
        }
        setState("ready");
      } catch (error) {
        if (!active) return;
        setState(mapApiErrorToStatus(error));
      }
    };

    void load();
    return () => {
      active = false;
    };
  }, [id]);

  const openFile = async () => {
    if (!meta || !linkHash) return;
    setPasswordError("");
    setDownloadError("");
    setState("decrypting");

    // 1. Unwrap the content key locally BEFORE requesting ciphertext so wrong passwords never burn downloads.
    let contentKey: CryptoKey;
    try {
      contentKey = await unwrapContentKey(linkHash, passwordProtected ? password : undefined);
    } catch (error) {
      const reason = error instanceof Error ? error.message : "INVALID_KEY";
      if (reason === "PASSWORD_REQUIRED" || reason === "PASSWORD_INVALID") {
        setPasswordError(
          reason === "PASSWORD_REQUIRED"
            ? "Enter the password provided by the sender."
            : "That password did not unlock the file. Try again.",
        );
      } else {
        setDownloadError("This link could not be unlocked. Check that you opened the complete private link.");
      }
      setState("ready");
      return;
    }

    // 2. Decrypt client-encrypted filename & MIME metadata using the unwrapped key.
    let resolvedName = fileName;
    let resolvedType = mimeType;
    if (meta.encryptedFileName) {
      try {
        const decryptedMeta = await decryptMetadataWithKey(meta.encryptedFileName, contentKey);
        resolvedName = decryptedMeta.name;
        resolvedType = decryptedMeta.type;
        setFileName(resolvedName);
        setMimeType(resolvedType);
      } catch {
        setDownloadError("The encrypted file metadata failed integrity verification.");
        setState("ready");
        return;
      }
    }

    // 3. Download ciphertext from Flask (or reuse session cache on retry).
    let downloaded = cachedDownload.current;
    if (!downloaded) {
      try {
        downloaded = await downloadCiphertext(id);
        cachedDownload.current = downloaded;
      } catch (error) {
        if (
          error instanceof VaultXApiError &&
          ["LINK_EXPIRED", "LINK_REVOKED", "DOWNLOAD_LIMIT_REACHED", "LINK_NOT_FOUND", "FILE_UNAVAILABLE"].includes(
            error.code,
          )
        ) {
          setState(mapApiErrorToStatus(error));
          return;
        }
        setDownloadError(
          error instanceof Error ? error.message : "Could not download the encrypted file from the server.",
        );
        setState("ready");
        return;
      }
    }

    // 4. Decrypt ciphertext in browser and verify AES-GCM authentication tag.
    const iv = downloaded.iv ?? meta.iv;
    if (!iv) {
      setDownloadError("Missing decryption IV from server response.");
      setState("ready");
      return;
    }

    try {
      const clearBytes = await decryptWithKey(contentKey, downloaded.cipherBytes, iv);
      const fileBlob = new Blob([clearBytes], { type: resolvedType });
      const objectUrl = URL.createObjectURL(fileBlob);
      const anchor = document.createElement("a");
      anchor.href = objectUrl;
      anchor.download = resolvedName;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1500);
      cachedDownload.current = null;
      setPassword("");
      setState("done");
      toast.success("File decrypted in your browser.");
    } catch {
      setDownloadError("Ciphertext verification failed. The encrypted file or IV may be corrupted or tampered with.");
      setState("ready");
    }
  };

  return (
    <div className="receiver-page min-h-screen bg-background">
      <header className="upload-header"><div className="page-wrap flex h-[72px] items-center justify-between"><Link to="/" aria-label="VAULTX home"><VaultxLogo /></Link><Button asChild variant="ghost" size="sm"><Link to="/dashboard"><ArrowLeft className="h-4 w-4" /> My vault</Link></Button></div></header>
      <main className="receiver-main">
        {state === "loading" ? <div className="loading-state"><span className="loading-mark" /><p>Checking the private link…</p></div> : state === "ready" || state === "decrypting" || state === "done" ? (
          <section className="vault-panel receiver-card">
            <div className="receiver-mark"><ShieldCheck className="h-6 w-6" /></div>
            <p className="dashboard-kicker mt-5">PRIVATE FILE HANDOFF</p>
            <h1 className="mt-3 font-display text-2xl font-semibold text-foreground">A file was shared with you.</h1>
            <p className="mt-2 text-sm leading-6 text-muted-foreground">The link key stays in your browser. Decryption happens here, after you choose to open it.</p>
            {meta && <div className="receiver-file"><span className="selected-file-icon"><FileKey2 className="h-5 w-5" /></span><div className="min-w-0 flex-1"><p className="truncate text-sm font-semibold text-foreground">{fileName}</p><p className="mt-1 text-xs text-muted-foreground">{formatBytes(meta.fileSize)} · {getExpiryLabel(meta.expiresAt)}</p></div><span className="status-badge status-active">Encrypted</span></div>}
            {passwordProtected && state !== "done" && <div className="mt-5 text-left"><label htmlFor="receiver-password" className="setting-label">Link password</label><Input id="receiver-password" type="password" autoComplete="current-password" placeholder="Enter the password from the sender" value={password} onChange={(event) => setPassword(event.target.value)} disabled={state === "decrypting"} className="mt-2" />{passwordError && <p role="alert" className="mt-2 text-xs text-destructive">{passwordError}</p>}</div>}
            {downloadError && <p role="alert" className="mt-4 rounded-md border border-destructive/30 bg-destructive/10 p-3 text-left text-xs leading-5 text-destructive">{downloadError}</p>}
            {state === "done" ? <div className="receiver-success mt-6"><Check className="h-5 w-5" /><div><p className="text-sm font-semibold text-foreground">File decrypted and opened</p><p className="mt-1 text-xs text-muted-foreground">The readable file was created in this browser.</p></div></div> : <Button className="mt-6 h-11 w-full shadow-none" onClick={() => void openFile()} disabled={state === "decrypting"}>{state === "decrypting" ? <><span className="loading-mark loading-mark-small" /> Decrypting locally…</> : <><ArrowDownToLine className="h-4 w-4" /> Decrypt & download</>}</Button>}
            <div className="receiver-note"><LockKeyhole className="h-4 w-4 shrink-0" /><p>Decryption happens locally in your browser. The server only stores ciphertext and never receives your link key or password.</p></div>
          </section>
        ) : (
          <ReceiverError status={state} />
        )}
      </main>
    </div>
  );
}

function ReceiverError({ status }: { status: ReceiverState }) {
  const details: Record<ShareStatus, { title: string; description: string }> = {
    missing: { title: "This link isn't available here", description: "This share could not be found on the server, or the private key fragment (#key=...) is missing from the link." },
    expired: { title: "This link has expired", description: "The sender's expiry setting has passed. Ask them to create a new private link." },
    revoked: { title: "This link was revoked", description: "The sender turned off access to this file." },
    exhausted: { title: "Download limit reached", description: "This link has already reached its maximum number of downloads." },
    active: { title: "This link isn't available", description: "The file could not be opened." },
  };
  const content = details[status as ShareStatus] ?? details.missing;
  return <section className="error-state"><span className="error-state-icon"><ShieldAlert className="h-5 w-5" /></span><p className="dashboard-kicker mt-5">PRIVATE LINK UNAVAILABLE</p><h1 className="mt-3 font-display text-2xl font-semibold text-foreground">{content.title}</h1><p className="mt-3 max-w-md text-sm leading-6 text-muted-foreground">{content.description}</p><Button asChild variant="outline" className="mt-6 border-border/80 bg-transparent"><Link to="/">Return to VAULTX</Link></Button></section>;
}