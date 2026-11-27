import { createFileRoute, Link } from "@tanstack/react-router";
import { ArrowLeft, ArrowUpRight, Check, CircleHelp, FileKey2, LockKeyhole, Shield, ShieldAlert } from "lucide-react";
import { useEffect, useState } from "react";

import { Button } from "@/components/ui/button";
import { StatusBadge, VaultxLogo } from "@/components/vaultx/shared";
import { getShare } from "@/lib/vault-store";
import {
  getFileMetadata,
  getRemoteLinkActivity,
  hasOwnerToken,
  type RemoteActivity,
  type RemoteFileMetadata,
} from "@/lib/vaultx-api";
import { formatBytes, formatDateTime, getShareStatus, type ShareStatus, type VaultActivity, type VaultShareRecord } from "@/lib/vaultx";

export const Route = createFileRoute("/receipt/$id")({
  head: () => ({
    meta: [
      { title: "Privacy receipt — VAULTX" },
      { name: "description", content: "Review the encryption method, key handling, storage boundary, expiry, and access activity for a VAULTX share." },
      { property: "og:title", content: "Privacy receipt — VAULTX" },
      { property: "og:description", content: "A transparent record of how a private file handoff was handled." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: ReceiptPage,
});

interface ReceiptModel {
  id: string;
  fileName: string;
  localMetadataAvailable: boolean;
  size: number;
  createdAt: number;
  expiresAt: number;
  maxDownloads: number | null;
  downloads: number;
  status: ShareStatus;
  passwordProtected: boolean | null;
  selfDestruct: boolean;
  activities: VaultActivity[];
  serverConnected: boolean;
  ownerTokenPresent: boolean;
}

export function ReceiptPage() {
  const { id } = Route.useParams();
  const [receipt, setReceipt] = useState<ReceiptModel | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;

    const load = async () => {
      const ownerPresent = hasOwnerToken(id);
      const [localRecord, remoteMeta, remoteActivity] = await Promise.all([
        getShare(id).catch((): VaultShareRecord | null => null),
        getFileMetadata(id).catch((): RemoteFileMetadata | null => null),
        ownerPresent ? getRemoteLinkActivity(id).catch((): RemoteActivity[] | null => null) : Promise.resolve(null),
      ]);

      if (!active) return;

      if (!remoteMeta && !localRecord) {
        setReceipt(null);
        setLoading(false);
        return;
      }

      const status: ShareStatus = remoteMeta
        ? remoteMeta.status
        : localRecord
          ? getShareStatus(localRecord)
          : "missing";

      const activities: VaultActivity[] = remoteActivity
        ? remoteActivity.map((item) => ({ kind: item.kind, at: item.at }))
        : (localRecord?.activities ?? []);

      setReceipt({
        id,
        fileName: localRecord?.fileName ?? "Encrypted file (sender filename not stored on server)",
        localMetadataAvailable: Boolean(localRecord),
        size: remoteMeta?.fileSize ?? localRecord?.size ?? 0,
        createdAt: remoteMeta?.createdAt ?? localRecord?.createdAt ?? Date.now(),
        expiresAt: remoteMeta?.expiresAt ?? localRecord?.expiresAt ?? Date.now(),
        maxDownloads: remoteMeta ? remoteMeta.maxDownloads : (localRecord?.maxDownloads ?? null),
        downloads: remoteMeta?.downloads ?? localRecord?.downloads ?? 0,
        status,
        passwordProtected: localRecord ? localRecord.passwordProtected : null,
        selfDestruct: localRecord?.selfDestruct ?? (remoteMeta?.maxDownloads === 1),
        activities,
        serverConnected: Boolean(remoteMeta),
        ownerTokenPresent: ownerPresent && remoteActivity !== null,
      });
      setLoading(false);
    };

    void load();
    return () => {
      active = false;
    };
  }, [id]);

  return (
    <div className="receipt-page min-h-screen bg-background">
      <header className="upload-header"><div className="page-wrap flex h-[72px] items-center justify-between"><Link to="/" aria-label="VAULTX home"><VaultxLogo /></Link><Button asChild variant="ghost" size="sm"><Link to="/dashboard"><ArrowLeft className="h-4 w-4" /> My vault</Link></Button></div></header>
      <main className="page-wrap receipt-main">
        {loading ? <div className="loading-state"><span className="loading-mark" /><p>Preparing your privacy receipt…</p></div> : !receipt ? <div className="error-state"><span className="error-state-icon"><CircleHelp className="h-5 w-5" /></span><h1 className="mt-5 font-display text-2xl font-semibold text-foreground">Receipt not found</h1><p className="mt-2 text-sm text-muted-foreground">This receipt is not available on the server or in this browser's sender index.</p><Button asChild className="mt-6"><Link to="/dashboard">Return to your vault</Link></Button></div> : (
          <>
            <div className="receipt-intro"><p className="dashboard-kicker">TRANSPARENT BY DESIGN</p><h1 className="mt-3 font-display text-3xl font-semibold text-foreground md:text-4xl">Your Privacy Receipt</h1><p className="mt-3 max-w-2xl text-sm leading-6 text-muted-foreground">A verifiable summary of how client-side encryption and server-side access controls handled this share.</p></div>
            <section className="receipt-file-banner"><span className="selected-file-icon"><FileKey2 className="h-5 w-5" /></span><div className="min-w-0 flex-1"><p className="truncate text-sm font-semibold text-foreground">{receipt.fileName}</p><p className="mt-1 text-xs text-muted-foreground">{formatBytes(receipt.size)} · created {formatDateTime(receipt.createdAt)}</p></div><StatusBadge status={receipt.status} /></section>
            <div className="receipt-layout mt-6">
              <section className="vault-panel receipt-facts">
                <div className="panel-heading"><div><h2 className="text-base font-semibold text-foreground">Security facts</h2><p className="mt-1 text-xs text-muted-foreground">Zero-knowledge boundary between browser and server</p></div><Shield className="h-5 w-5 text-vault-cyan" /></div>
                <ReceiptFact label="Encryption algorithm" value="AES-256-GCM · Web Crypto" state="confirmed" />
                <ReceiptFact label="Encryption location" value="Sender's browser before upload" state="confirmed" />
                <ReceiptFact label="Key sent to backend API" value="Never sent; key stays in URL #fragment" state="confirmed" />
                <ReceiptFact label="Plaintext filename & MIME sent" value="Never sent; encrypted client-side before upload" state="confirmed" />
                <ReceiptFact label="Server storage" value={receipt.serverConnected ? "Ciphertext-only bytes on VaultX backend" : "Server unreachable; showing local sender metadata"} state={receipt.serverConnected ? "confirmed" : "unverified"} />
                <ReceiptFact label="Recipient decryption" value="Cannot be verified by the server (server only counts ciphertext downloads)" state="unverified" />
              </section>
              <section className="vault-panel receipt-controls">
                <div className="panel-heading"><div><h2 className="text-base font-semibold text-foreground">Link controls</h2><p className="mt-1 text-xs text-muted-foreground">Server-enforced policy & sender settings</p></div><LockKeyhole className="h-5 w-5 text-vault-cyan" /></div>
                <ReceiptFact label="Expiry" value={formatDateTime(receipt.expiresAt)} state={receipt.serverConnected ? "confirmed" : "unverified"} />
                <ReceiptFact label="Download limit" value={receipt.maxDownloads === null ? "Unlimited" : `${receipt.maxDownloads} maximum`} state={receipt.serverConnected ? "confirmed" : "unverified"} />
                <ReceiptFact label="Downloads recorded" value={`${receipt.downloads}`} state={receipt.serverConnected ? "confirmed" : "unverified"} />
                <ReceiptFact label="Password gate" value={receipt.passwordProtected === null ? "Unavailable locally (client-side fragment wrap only)" : receipt.passwordProtected ? "Enabled · key wrapped with PBKDF2-derived AES-GCM" : "Not enabled"} state={receipt.passwordProtected === null ? "unverified" : "confirmed"} />
                <ReceiptFact label="Self-destruct" value={receipt.selfDestruct ? "Enabled (1 download limit + immediate blob cleanup)" : "Not enabled"} state={receipt.localMetadataAvailable ? "confirmed" : "unverified"} />
              </section>
            </div>
            <section className="vault-panel receipt-architecture mt-6">
              <div className="panel-heading"><div><h2 className="text-base font-semibold text-foreground">The file's path</h2><p className="mt-1 text-xs text-muted-foreground">Zero-knowledge handoff from sender browser to receiver browser</p></div></div>
              <div className="receipt-flow"><ReceiptNode title="Sender browser" detail="Readable original" icon={<FileKey2 className="h-5 w-5" />} /><span className="receipt-connector" /><ReceiptNode title="Web Crypto" detail="AES-GCM encryption" icon={<LockKeyhole className="h-5 w-5" />} /><span className="receipt-connector" /><ReceiptNode title="VaultX server" detail="Ciphertext only" icon={<Shield className="h-5 w-5" />} /><span className="receipt-connector" /><ReceiptNode title="Receiver browser" detail="Local decryption" icon={<Shield className="h-5 w-5" />} /></div>
              <div className="receipt-verification"><ShieldAlert className="h-4 w-4 shrink-0" /><p><strong>Zero-knowledge limit:</strong> The server enforces expiry, download counts, and revocation, and records ciphertext downloads—it cannot read plaintext or verify whether a recipient successfully decrypted the file.</p></div>
            </section>
            <section className="vault-panel receipt-activity mt-6">
              <div className="panel-heading"><div><h2 className="text-base font-semibold text-foreground">Access activity</h2><p className="mt-1 text-xs text-muted-foreground">{receipt.ownerTokenPresent ? "Events authenticated from the VaultX server" : "Server activity log requires the sender's owner token; showing local history if available"}</p></div></div>
              {receipt.activities.length ? <div className="activity-list">{[...receipt.activities].sort((a, b) => b.at - a.at).map((event, index) => <div className="activity-row" key={`${event.kind}-${event.at}-${index}`}><span className={`activity-icon activity-${event.kind}`}>{event.kind === "shared" ? <FileKey2 className="h-4 w-4" /> : event.kind === "downloaded" ? <Check className="h-4 w-4" /> : <ShieldAlert className="h-4 w-4" />}</span><div className="min-w-0 flex-1"><p className="text-sm font-medium text-foreground">{event.kind === "shared" ? "Encrypted file uploaded" : event.kind === "downloaded" ? "Ciphertext downloaded" : "Share link revoked"}</p><p className="mt-1 text-xs text-muted-foreground">{formatDateTime(event.at)}</p></div><ArrowUpRight className="h-4 w-4 text-muted-foreground" /></div>)}</div> : <p className="py-8 text-center text-sm text-muted-foreground">No activity has been recorded.</p>}
            </section>
            <div className="mt-6 flex justify-center"><Button asChild variant="outline" className="border-border/80 bg-transparent"><Link to="/dashboard">Return to your vault</Link></Button></div>
          </>
        )}
      </main>
    </div>
  );
}

function ReceiptFact({ label, value, state }: { label: string; value: string; state: "confirmed" | "unverified" }) {
  return <div className="receipt-fact"><div><p className="text-sm text-muted-foreground">{label}</p><p className="mt-1 text-sm font-medium leading-6 text-foreground">{value}</p></div><span className={`receipt-fact-state ${state}`} title={state === "confirmed" ? "Confirmed by implementation" : "Cannot be verified by server or unavailable locally"}>{state === "confirmed" ? <Check className="h-4 w-4" /> : <CircleHelp className="h-4 w-4" />}</span></div>;
}

function ReceiptNode({ title, detail, icon }: { title: string; detail: string; icon: React.ReactNode }) {
  return <div className="receipt-node"><span className="receipt-node-icon">{icon}</span><strong>{title}</strong><span>{detail}</span></div>;
}