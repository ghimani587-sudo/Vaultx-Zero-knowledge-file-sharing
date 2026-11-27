import { createFileRoute, Link } from "@tanstack/react-router";
import { ArrowRight, Check, Copy, ExternalLink, LockKeyhole, ReceiptText, ShieldCheck, ShieldOff } from "lucide-react";
import { QRCodeSVG } from "qrcode.react";
import { useEffect, useState } from "react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { StatusBadge, VaultxLogo } from "@/components/vaultx/shared";
import {
  decryptMetadataWithKey,
  hasKeyFragment,
  isPasswordProtectedFragment,
  unwrapContentKey,
} from "@/lib/vault-crypto";
import { getShare, revokeShare } from "@/lib/vault-store";
import { getFileMetadata, hasOwnerToken, revokeRemoteLink, type RemoteFileMetadata } from "@/lib/vaultx-api";
import { formatBytes, getExpiryLabel, type ShareStatus } from "@/lib/vaultx";

export const Route = createFileRoute("/share/$id")({
  head: () => ({
    meta: [
      { title: "Secure link created — VAULTX" },
      { name: "description", content: "Your file was encrypted in this browser. Review the private link and its access settings." },
      { property: "og:title", content: "Secure link created — VAULTX" },
      { property: "og:description", content: "Review your encrypted file handoff and privacy controls." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: SharePage,
});

interface ShareViewModel {
  id: string;
  fileName: string;
  size: number;
  expiresAt: number;
  maxDownloads: number | null;
  downloads: number;
  passwordProtected: boolean;
  selfDestruct: boolean;
  status: ShareStatus;
}

export function SharePage() {
  const { id } = Route.useParams();
  const [share, setShare] = useState<ShareViewModel | null>(null);
  const [shareUrl, setShareUrl] = useState("");
  const [copied, setCopied] = useState(false);
  const [revoking, setRevoking] = useState(false);
  const [loading, setLoading] = useState(true);
  const [canRevoke, setCanRevoke] = useState(false);

  useEffect(() => {
    let active = true;

    const load = async () => {
      const hash = window.location.hash;
      const fragmentValid = hasKeyFragment(hash);
      const fragmentProtected = isPasswordProtectedFragment(hash);

      const [remoteResult, localRecord] = await Promise.all([
        getFileMetadata(id).catch((): RemoteFileMetadata | null => null),
        getShare(id).catch(() => null),
      ]);

      if (!active) return;
      if (!remoteResult) {
        setShare(null);
        setLoading(false);
        return;
      }

      let resolvedName = localRecord?.fileName ?? "Encrypted file";
      if (!localRecord?.fileName && fragmentValid && !fragmentProtected && remoteResult.encryptedFileName) {
        try {
          const key = await unwrapContentKey(hash);
          const meta = await decryptMetadataWithKey(remoteResult.encryptedFileName, key);
          resolvedName = meta.name;
        } catch {
          /* Keep fallback name */
        }
      }

      if (!active) return;

      setShare({
        id: remoteResult.id,
        fileName: resolvedName,
        size: localRecord?.size ?? remoteResult.fileSize,
        expiresAt: remoteResult.expiresAt,
        maxDownloads: remoteResult.maxDownloads,
        downloads: remoteResult.downloads,
        passwordProtected: localRecord?.passwordProtected ?? fragmentProtected,
        selfDestruct: localRecord?.selfDestruct ?? remoteResult.maxDownloads === 1,
        status: remoteResult.status,
      });

      if (fragmentValid) {
        setShareUrl(`${window.location.origin}/receive/${encodeURIComponent(id)}${hash}`);
      } else {
        setShareUrl("");
      }
      setCanRevoke(hasOwnerToken(id));
      setLoading(false);
    };

    void load();
    return () => {
      active = false;
    };
  }, [id]);

  const copyLink = async () => {
    if (!shareUrl) return;
    try {
      await navigator.clipboard.writeText(shareUrl);
      setCopied(true);
      toast.success("Secure link copied.");
      window.setTimeout(() => setCopied(false), 2200);
    } catch {
      toast.error("Clipboard access was blocked. Select and copy the link instead.");
    }
  };

  const handleRevoke = async () => {
    if (!share || share.status !== "active") return;
    setRevoking(true);
    try {
      await revokeRemoteLink(share.id);
      try {
        await revokeShare(share.id);
      } catch {
        /* Local sender index update is best-effort */
      }
      setShare({ ...share, status: "revoked" });
      toast.success("Link revoked. Ciphertext deleted from server.");
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "Could not revoke this link.");
    } finally {
      setRevoking(false);
    }
  };

  if (loading) return <ShareLoading />;
  if (!share) return <ShareUnavailable />;

  return (
    <div className="success-page min-h-screen bg-background">
      <header className="upload-header"><div className="page-wrap flex h-[72px] items-center justify-between"><Link to="/" aria-label="VAULTX home"><VaultxLogo /></Link><Button asChild variant="ghost" size="sm"><Link to="/dashboard">My vault <ArrowRight className="h-4 w-4" /></Link></Button></div></header>
      <main className="page-wrap success-main">
        <div className="success-check"><span className="success-check-ring"><Check className="h-7 w-7" /></span><span className="success-pulse" /></div>
        <p className="dashboard-kicker mt-5">END-TO-END CIPHERTEXT UPLOADED</p>
        <h1 className="mt-3 font-display text-3xl font-semibold text-foreground md:text-4xl">Your private link is ready.</h1>
        <p className="mt-3 max-w-xl text-sm leading-6 text-muted-foreground">Only encrypted ciphertext was uploaded to the server. The decryption key lives in the URL fragment and is never sent in HTTP requests.</p>
        <div className="success-grid mt-9">
          <section className="vault-panel success-link-panel">
            <div className="success-file-row"><span className="selected-file-icon"><LockKeyhole className="h-5 w-5" /></span><div className="min-w-0 flex-1"><p className="truncate text-sm font-semibold text-foreground">{share.fileName}</p><p className="mt-1 text-xs text-muted-foreground">{formatBytes(share.size)} · AES-256-GCM</p></div><StatusBadge status={share.status} /></div>
            {shareUrl ? (
              <div className="mt-6"><label className="setting-label" htmlFor="generated-link">Private share link</label><div className="generated-link-row mt-2"><input id="generated-link" className="generated-link-input" readOnly value={shareUrl} onFocus={(event) => event.currentTarget.select()} /><Button onClick={() => void copyLink()} className="shrink-0 shadow-none">{copied ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}{copied ? "Copied" : "Copy link"}</Button></div></div>
            ) : (
              <div className="mt-6 rounded-md border border-border bg-background/60 p-3 text-xs leading-5 text-muted-foreground">The decryption key fragment is missing from this URL. Because keys are never stored on the server, only the link shown immediately after upload contains the secret key.</div>
            )}
            <div className="share-control-summary"><SummaryItem label="Expires" value={getExpiryLabel(share.expiresAt)} /><SummaryItem label="Downloads" value={share.maxDownloads === null ? "Unlimited" : `${share.downloads} / ${share.maxDownloads}`} /><SummaryItem label="Password" value={share.passwordProtected ? "Required" : "Not set"} /><SummaryItem label="Self-destruct" value={share.selfDestruct ? "After first open" : "Off"} /></div>
            <div className="success-notice"><ShieldCheck className="h-4 w-4 shrink-0" /><p>Recipients on any browser or device can decrypt this file using the complete link (including the `#key=` fragment).</p></div>
            <div className="mt-5 flex flex-wrap gap-2">
              {shareUrl && <Button asChild variant="outline" className="border-border/80 bg-transparent"><a href={shareUrl} target="_blank" rel="noreferrer">Open receiver preview <ExternalLink className="h-4 w-4" /></a></Button>}
              <Button asChild variant="ghost"><Link to="/receipt/$id" params={{ id: share.id }}><ReceiptText className="h-4 w-4" /> View privacy receipt</Link></Button>
              {canRevoke && share.status === "active" && (
                <Button type="button" variant="outline" className="border-destructive/40 text-destructive hover:bg-destructive/10" disabled={revoking} onClick={() => void handleRevoke()}>
                  <ShieldOff className="h-4 w-4" /> {revoking ? "Revoking…" : "Revoke link"}
                </Button>
              )}
            </div>
          </section>
          <aside className="vault-panel qr-panel"><div className="qr-heading"><span className="qr-lock"><LockKeyhole className="h-4 w-4" /></span><div><p className="text-sm font-semibold text-foreground">Scan to open</p><p className="mt-1 text-xs text-muted-foreground">The QR includes your private link key.</p></div></div><div className="qr-frame">{shareUrl ? <QRCodeSVG value={shareUrl} size={176} level="Q" includeMargin fgColor="var(--qr-fg)" bgColor="var(--qr-bg)" /> : <span className="text-xs text-muted-foreground">Key fragment unavailable</span>}</div><p className="text-center text-xs leading-5 text-muted-foreground">Treat this code like the link. Anyone who has it can attempt to open the file.</p></aside>
        </div>
        <div className="mt-9 text-center"><Button asChild variant="ghost"><Link to="/dashboard">Return to your vault <ArrowRight className="h-4 w-4" /></Link></Button></div>
      </main>
    </div>
  );
}

function SummaryItem({ label, value }: { label: string; value: string }) {
  return <div className="summary-item"><span>{label}</span><strong>{value}</strong></div>;
}

function ShareLoading() {
  return <div className="min-h-screen bg-background"><header className="upload-header"><div className="page-wrap flex h-[72px] items-center"><VaultxLogo /></div></header><div className="loading-state"><span className="loading-mark" /><p>Preparing your secure link…</p></div></div>;
}

function ShareUnavailable() {
  return <div className="min-h-screen bg-background"><header className="upload-header"><div className="page-wrap flex h-[72px] items-center"><VaultxLogo /></div></header><div className="error-state"><span className="error-state-icon"><LockKeyhole className="h-5 w-5" /></span><h1 className="mt-5 font-display text-2xl font-semibold text-foreground">Link details unavailable</h1><p className="mt-2 text-sm text-muted-foreground">This share could not be found on the VaultX server.</p><Button asChild className="mt-6"><Link to="/dashboard">Return to your vault</Link></Button></div></div>;
}