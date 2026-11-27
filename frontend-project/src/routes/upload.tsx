import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { ArrowLeft, Check, FileKey2, LockKeyhole, ShieldCheck, UploadCloud, X } from "lucide-react";
import { useRef, useState, type DragEvent, type ChangeEvent } from "react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Eyebrow, VaultxLogo } from "@/components/vaultx/shared";
import { encryptFile } from "@/lib/vault-crypto";
import { saveShare } from "@/lib/vault-store";
import { uploadCiphertext } from "@/lib/vaultx-api";
import { calculateExpiry, formatBytes, MAX_FILE_BYTES, type ExpiryChoice, type VaultShareRecord } from "@/lib/vaultx";

export const Route = createFileRoute("/upload")({
  head: () => ({
    meta: [
      { title: "Secure file upload — VAULTX" },
      { name: "description", content: "Choose a file, encrypt it with AES-256-GCM in your browser, and set expiry and download controls." },
      { property: "og:title", content: "Secure file upload — VAULTX" },
      { property: "og:description", content: "Encrypt a file locally and create a private share link." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: UploadPage,
});

type UploadStage = "preparing" | "encrypting" | "saving" | "creating";
const uploadStages: { id: UploadStage; label: string }[] = [
  { id: "preparing", label: "Prepare file" },
  { id: "encrypting", label: "Encrypt in browser" },
  { id: "saving", label: "Upload encrypted bytes" },
  { id: "creating", label: "Create secure link" },
];

export function UploadPage() {
  const navigate = useNavigate();
  const fileInput = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [dragging, setDragging] = useState(false);
  const [expiry, setExpiry] = useState<ExpiryChoice>("1d");
  const [downloadLimit, setDownloadLimit] = useState("3");
  const [passwordEnabled, setPasswordEnabled] = useState(false);
  const [password, setPassword] = useState("");
  const [selfDestruct, setSelfDestruct] = useState(false);
  const [stage, setStage] = useState<UploadStage | null>(null);
  const busy = stage !== null;

  const handleSelfDestructChange = (enabled: boolean) => {
    setSelfDestruct(enabled);
    if (enabled) {
      setDownloadLimit("1");
    }
  };

  const acceptFile = (candidate?: File) => {
    if (!candidate) return;
    if (candidate.size > MAX_FILE_BYTES) {
      toast.error("This file is over the 25 MB limit.");
      return;
    }
    setFile(candidate);
  };

  const onFileChange = (event: ChangeEvent<HTMLInputElement>) => acceptFile(event.target.files?.[0]);
  const onDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setDragging(false);
    acceptFile(event.dataTransfer.files[0]);
  };

  const submit = async () => {
    if (!file) {
      toast.error("Choose a file to encrypt first.");
      return;
    }
    if (passwordEnabled && password.trim().length < 8) {
      toast.error("Use at least 8 characters for the link password.");
      return;
    }
    setStage("preparing");
    try {
      const createdAt = Date.now();
      const fileName = file.name || "shared-file";
      const mimeType = file.type || "application/octet-stream";
      const effectiveMaxDownloads = selfDestruct
        ? 1
        : downloadLimit === "unlimited"
          ? null
          : Number(downloadLimit);

      setStage("encrypting");
      const encrypted = await encryptFile(file, passwordEnabled ? password : undefined, {
        name: fileName,
        type: mimeType,
      });

      setStage("saving");
      const uploaded = await uploadCiphertext({
        fileName,
        mimeType,
        expiresAt: calculateExpiry(expiry, createdAt),
        expiry,
        maxDownloads: effectiveMaxDownloads,
        selfDestruct,
        encryptedFileName: encrypted.encryptedFileName,
        ciphertext: new Blob([encrypted.cipherBytes], { type: "application/octet-stream" }),
        iv: encrypted.iv,
      });

      setStage("creating");
      // Store only lightweight sender metadata for Dashboard; never store keys, passwords, or ciphertext bytes.
      const senderRecord: VaultShareRecord = {
        id: uploaded.id,
        fileName,
        mimeType,
        size: file.size,
        createdAt,
        expiresAt: uploaded.expiresAt,
        maxDownloads: uploaded.maxDownloads,
        downloads: 0,
        selfDestruct: uploaded.selfDestruct,
        revokedAt: null,
        iv: encrypted.iv,
        passwordProtected: encrypted.passwordProtected,
        activities: [{ kind: "shared", at: createdAt }],
      };
      try {
        await saveShare(senderRecord);
      } catch {
        /* Local dashboard index is optional; do not fail a completed remote upload */
      }

      const fragment = encrypted.keyFragment;
      setPassword("");
      await navigate({ to: "/share/$id", params: { id: uploaded.id }, hash: fragment.slice(1), replace: true });
    } catch (error) {
      setStage(null);
      toast.error(error instanceof Error ? error.message : "The file could not be encrypted and uploaded.");
    }
  };

  return (
    <div className="upload-page min-h-screen bg-background">
      <header className="upload-header"><div className="page-wrap flex h-[72px] items-center justify-between"><Link to="/" aria-label="VAULTX home"><VaultxLogo /></Link><Button asChild variant="ghost" size="sm"><Link to="/dashboard">My vault <ArrowLeft className="h-4 w-4" /></Link></Button></div></header>
      <main className="page-wrap upload-main">
        <div className="upload-heading"><Eyebrow>PRIVATE FILE HANDOFF</Eyebrow><h1 className="mt-4 font-display text-3xl font-semibold text-foreground md:text-4xl">Encrypt a file before it leaves your hands.</h1><p className="mt-3 max-w-2xl text-sm leading-6 text-muted-foreground">Choose your controls, encrypt in this browser, and upload only encrypted bytes and encrypted metadata.</p></div>

        <div className="upload-layout mt-9">
          <section className="upload-main-column">
            <div className={`dropzone ${dragging ? "dropzone-active" : ""} ${file ? "dropzone-has-file" : ""}`} onDragOver={(event) => { event.preventDefault(); setDragging(true); }} onDragLeave={() => setDragging(false)} onDrop={onDrop}>
              {!file ? (
                <>
                  <input ref={fileInput} type="file" className="sr-only" onChange={onFileChange} aria-label="Choose a file to encrypt" />
                  <span className="dropzone-icon"><UploadCloud className="h-6 w-6" /></span>
                  <h2 className="mt-5 text-base font-semibold text-foreground">Drop a file to secure it</h2>
                  <p className="mt-2 text-sm text-muted-foreground">or choose one from your device</p>
                  <Button type="button" variant="outline" className="mt-5 border-border/80 bg-background" onClick={() => fileInput.current?.click()}>Browse files</Button>
                  <p className="mt-5 text-xs text-muted-foreground">Up to 25 MB · any file type</p>
                </>
              ) : (
                <div className="selected-file-row">
                  <span className="selected-file-icon"><FileKey2 className="h-5 w-5" /></span>
                  <div className="min-w-0 flex-1"><p className="truncate text-sm font-semibold text-foreground">{file.name}</p><p className="mt-1 text-xs text-muted-foreground">{formatBytes(file.size)} · ready for browser encryption</p></div>
                  <Button type="button" variant="ghost" size="icon" aria-label="Remove selected file" disabled={busy} onClick={() => { setFile(null); if (fileInput.current) fileInput.current.value = ""; }}><X className="h-4 w-4" /></Button>
                </div>
              )}
            </div>
            <div className="local-only-callout"><ShieldCheck className="h-4 w-4 shrink-0" /><span>Original file stays here. Only encrypted ciphertext and encrypted metadata are uploaded.</span></div>
          </section>

          <section className="vault-panel upload-settings">
            <div className="upload-settings-heading"><div><p className="text-sm font-semibold text-foreground">Link controls</p><p className="mt-1 text-xs text-muted-foreground">Choose access rules before creating the link.</p></div><span className="upload-settings-icon"><LockKeyhole className="h-4 w-4" /></span></div>
            <div className="setting-field"><label className="setting-label" htmlFor="expiry">Link expiry</label><Select value={expiry} onValueChange={(value) => setExpiry(value as ExpiryChoice)} disabled={busy}><SelectTrigger id="expiry"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="1h">1 hour</SelectItem><SelectItem value="1d">1 day</SelectItem><SelectItem value="7d">7 days</SelectItem></SelectContent></Select></div>
            <div className="setting-field"><label className="setting-label" htmlFor="downloads">Maximum downloads</label><Select value={selfDestruct ? "1" : downloadLimit} onValueChange={setDownloadLimit} disabled={busy || selfDestruct}><SelectTrigger id="downloads"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="1">1 download</SelectItem><SelectItem value="3">3 downloads</SelectItem><SelectItem value="5">5 downloads</SelectItem><SelectItem value="unlimited">Unlimited</SelectItem></SelectContent></Select>{selfDestruct && <p className="mt-1 text-xs text-muted-foreground">Self-destruct locks maximum downloads to 1.</p>}</div>
            <div className="setting-toggle-row"><div><p className="text-sm font-medium text-foreground">Password protection</p><p className="mt-1 text-xs leading-5 text-muted-foreground">Wrap the file key with a password.</p></div><Switch checked={passwordEnabled} onCheckedChange={(value) => { setPasswordEnabled(value); if (!value) setPassword(""); }} disabled={busy} aria-label="Password protection" /></div>
            {passwordEnabled && <div className="setting-field"><label className="setting-label" htmlFor="share-password">Link password</label><Input id="share-password" type="password" autoComplete="new-password" placeholder="At least 8 characters" value={password} onChange={(event) => setPassword(event.target.value)} disabled={busy} /><p className="mt-1 text-xs text-muted-foreground">Share this separately from the link.</p></div>}
            <div className="setting-toggle-row"><div><p className="text-sm font-medium text-foreground">Self-destruct after download</p><p className="mt-1 text-xs leading-5 text-muted-foreground">Remove ciphertext after its first successful open.</p></div><Switch checked={selfDestruct} onCheckedChange={handleSelfDestructChange} disabled={busy} aria-label="Self-destruct after download" /></div>
            <Button className="mt-6 h-11 w-full shadow-none" onClick={() => void submit()} disabled={busy || !file}>{busy ? <><span className="loading-mark loading-mark-small" /> {stage === "saving" ? "Uploading ciphertext…" : "Encrypting locally…"}</> : <><LockKeyhole className="h-4 w-4" /> Encrypt & create link</>}</Button>
            <p className="mt-3 text-center text-[11px] leading-5 text-muted-foreground">The encryption key stays in the URL fragment (#) and is never sent to the server.</p>
          </section>
        </div>

        {stage && <div className="upload-progress-panel" role="status" aria-live="polite"><div className="flex items-center justify-between gap-4"><p className="text-sm font-semibold text-foreground">{stage === "preparing" ? "Preparing your file" : stage === "encrypting" ? "Encrypting in this browser" : stage === "saving" ? "Uploading encrypted bytes" : "Creating your secure link"}</p><span className="text-xs text-vault-cyan">{uploadStages.findIndex((item) => item.id === stage) + 1} / 4</span></div><div className="upload-steps mt-4">{uploadStages.map((item) => { const currentIndex = uploadStages.findIndex((step) => step.id === stage); const itemIndex = uploadStages.indexOf(item); return <div className={`upload-step ${itemIndex < currentIndex ? "upload-step-done" : itemIndex === currentIndex ? "upload-step-current" : ""}`} key={item.id}><span>{itemIndex < currentIndex ? <Check className="h-3.5 w-3.5" /> : itemIndex + 1}</span><small>{item.label}</small></div>; })}</div></div>}
      </main>
    </div>
  );
}