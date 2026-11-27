import { createFileRoute, Link } from "@tanstack/react-router";
import {
  Activity,
  ArrowDownToLine,
  ArrowUpRight,
  Clock3,
  Download,
  FileKey2,
  Files,
  Link2,
  ReceiptText,
  ShieldCheck,
  ShieldOff,
  Trash2,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { DashboardShell, EmptyState, StatusBadge, type DashboardSection } from "@/components/vaultx/shared";
import { deleteShare, listShares, revokeShare } from "@/lib/vault-store";
import {
  clearOwnerToken,
  getRemoteLinkActivity,
  getRemoteLinkStatus,
  hasOwnerToken,
  revokeRemoteLink,
  VaultXApiError,
} from "@/lib/vaultx-api";
import { formatBytes, formatDate, formatDateTime, getExpiryLabel, getFileKind, getShareStatus, type ShareStatus, type VaultActivity, type VaultShareRecord } from "@/lib/vaultx";

export const Route = createFileRoute("/dashboard")({
  head: () => ({
    meta: [
      { title: "Vault dashboard — VAULTX" },
      { name: "description", content: "Manage encrypted files, shared-link limits, and privacy receipts in VAULTX." },
      { property: "og:title", content: "Vault dashboard — VAULTX" },
      { property: "og:description", content: "Manage your encrypted file handoffs and server access controls." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: DashboardPage,
});

function resolveStatus(share: VaultShareRecord): ShareStatus {
  return share.remoteStatus ?? getShareStatus(share);
}

export function DashboardPage() {
  const [section, setSection] = useState<DashboardSection>("overview");
  const [shares, setShares] = useState<VaultShareRecord[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [serverReachable, setServerReachable] = useState(true);
  const [compactRows, setCompactRows] = useState(false);
  const [showExactExpiry, setShowExactExpiry] = useState(false);

  const refreshShares = async () => {
    try {
      const localShares = await listShares();
      let anyNetworkFailure = false;

      const hydrated = await Promise.all(
        localShares.map(async (local): Promise<VaultShareRecord> => {
          try {
            const remote = await getRemoteLinkStatus(local.id);
            let activities = local.activities;
            if (hasOwnerToken(local.id)) {
              try {
                const remoteActivity = await getRemoteLinkActivity(local.id);
                activities = remoteActivity.map((item) => ({ kind: item.kind, at: item.at }));
              } catch {
                /* Keep local metadata activities if owner-token activity fetch fails */
              }
            }
            return {
              ...local,
              downloads: remote.downloads,
              expiresAt: remote.expiresAt,
              maxDownloads: remote.maxDownloads,
              revokedAt: remote.status === "revoked" ? (local.revokedAt ?? Date.now()) : null,
              remoteStatus: remote.status,
              activities,
            };
          } catch (error) {
            if (error instanceof VaultXApiError && error.code === "LINK_NOT_FOUND") {
              return { ...local, remoteStatus: "missing" };
            }
            anyNetworkFailure = true;
            return { ...local, remoteStatus: getShareStatus(local) };
          }
        }),
      );

      setServerReachable(!anyNetworkFailure);
      setShares(hydrated);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "The local sender index could not be opened.");
    } finally {
      setLoaded(true);
    }
  };

  useEffect(() => {
    void refreshShares();
  }, []);

  const sortedShares = useMemo(() => [...shares].sort((a, b) => b.createdAt - a.createdAt), [shares]);
  const activeCount = shares.filter((share) => resolveStatus(share) === "active").length;
  const expiredCount = shares.filter((share) => resolveStatus(share) === "expired").length;
  const totalDownloads = shares.reduce((total, share) => total + share.downloads, 0);
  const activityRows = shares
    .flatMap((share) => share.activities.map((activity) => ({ ...activity, fileName: share.fileName, id: share.id })))
    .sort((a, b) => b.at - a.at);

  const handleRevoke = async (id: string) => {
    try {
      await revokeRemoteLink(id);
      try {
        await revokeShare(id);
      } catch {
        /* Local index update is best-effort */
      }
      toast.success("Link revoked. Ciphertext deleted from server.");
      await refreshShares();
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "Could not revoke this link.");
    }
  };

  const handleDelete = async (id: string) => {
    const target = shares.find((item) => item.id === id);
    try {
      if (target && resolveStatus(target) === "active" && hasOwnerToken(id)) {
        try {
          await revokeRemoteLink(id);
        } catch (error) {
          if (!(error instanceof VaultXApiError && error.code === "LINK_NOT_FOUND")) {
            throw error;
          }
        }
      }
      clearOwnerToken(id);
      await deleteShare(id);
      toast.success("Removed from your sender index.");
      await refreshShares();
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "Could not remove this share.");
    }
  };

  const expiryText = (share: VaultShareRecord) => showExactExpiry ? formatDateTime(share.expiresAt) : getExpiryLabel(share.expiresAt);
  const apiConfigured = Boolean(import.meta.env["VITE_API_BASE_URL"]?.trim());

  return (
    <DashboardShell activeSection={section} onSectionChange={setSection}>
      {!loaded ? (
        <div className="loading-state"><span className="loading-mark" /><p>Syncing your vault…</p></div>
      ) : (
        <>
          {section === "overview" && (
            <>
              <div className="dashboard-heading-row">
                <div><p className="dashboard-kicker">PERSONAL WORKSPACE</p><h1 className="dashboard-title">Your vault, at a glance.</h1><p className="mt-2 text-sm text-muted-foreground">Manage your encrypted file handoffs. Only non-secret sender metadata is indexed locally.</p></div>
                <Button asChild className="hidden shadow-none sm:inline-flex"><Link to="/upload"><ArrowDownToLine className="h-4 w-4" /> Secure upload</Link></Button>
              </div>
              <div className="stat-grid mt-8">
                <StatCard label="Files shared" value={shares.length} icon={Files} caption="Indexed in this browser" />
                <StatCard label="Active links" value={activeCount} icon={Link2} caption="Live server status" />
                <StatCard label="Expired links" value={expiredCount} icon={Clock3} caption="No longer accessible" />
                <StatCard label="Downloads" value={totalDownloads} icon={Download} caption="Counted by server" />
              </div>
              <div className="dashboard-content-grid mt-8">
                <section className="vault-panel min-w-0">
                  <div className="panel-heading"><div><h2 className="text-base font-semibold text-foreground">Recent files</h2><p className="mt-1 text-xs text-muted-foreground">Latest encrypted handoffs</p></div><Button variant="ghost" size="sm" onClick={() => setSection("files")}>All files <ArrowUpRight className="h-4 w-4" /></Button></div>
                  <ShareTable shares={sortedShares.slice(0, 5)} compact={compactRows} expiryText={expiryText} onRevoke={handleRevoke} onDelete={handleDelete} />
                </section>
                <section className="vault-panel activity-panel">
                  <div className="panel-heading"><div><h2 className="text-base font-semibold text-foreground">Recent activity</h2><p className="mt-1 text-xs text-muted-foreground">Authenticated via owner token</p></div><Button variant="ghost" size="icon" aria-label="View all activity" onClick={() => setSection("activity")}><ArrowUpRight className="h-4 w-4" /></Button></div>
                  <ActivityList rows={activityRows.slice(0, 5)} />
                </section>
              </div>
              <p className="demo-disclaimer mt-6">
                <ShieldCheck className="h-4 w-4 shrink-0" />
                {serverReachable
                  ? "Connected to VaultX backend. Ciphertext stays on the server; keys and passwords are never stored locally or remotely."
                  : "Could not reach the VaultX server to verify live status. Showing cached sender metadata only."}
              </p>
            </>
          )}

          {section === "files" && (
            <>
              <div className="dashboard-heading-row"><div><p className="dashboard-kicker">SENDER INDEX</p><h1 className="dashboard-title">My files</h1><p className="mt-2 text-sm text-muted-foreground">Local sender metadata hydrated with live server link state.</p></div><Button asChild className="shadow-none"><Link to="/upload"><ArrowDownToLine className="h-4 w-4" /> Secure upload</Link></Button></div>
              <section className="vault-panel mt-7"><ShareTable shares={sortedShares} compact={compactRows} expiryText={expiryText} onRevoke={handleRevoke} onDelete={handleDelete} /></section>
            </>
          )}

          {section === "links" && (
            <>
              <div className="dashboard-heading-row"><div><p className="dashboard-kicker">ACCESS CONTROL</p><h1 className="dashboard-title">Shared links</h1><p className="mt-2 text-sm text-muted-foreground">Check live link state, limits, and privacy receipts.</p></div><Button asChild className="shadow-none"><Link to="/upload"><ArrowDownToLine className="h-4 w-4" /> Create link</Link></Button></div>
              {sortedShares.length === 0 ? <section className="vault-panel mt-7"><EmptyState icon={Link2} title="No shared links yet" description="Encrypted links you create in this browser will appear here." action={<Button asChild><Link to="/upload">Create your first link</Link></Button>} /></section> : (
                <div className="vault-panel mt-7 overflow-x-auto"><table className="vault-table min-w-[720px]"><thead><tr><th>File</th><th>Created</th><th>Expiry</th><th>Downloads</th><th>Status</th><th>Receipt</th><th /></tr></thead><tbody>{sortedShares.map((share) => { const status = resolveStatus(share); return <tr key={share.id}><td><div className="flex items-center gap-3"><span className="file-type-icon">{getFileKind(share.fileName)}</span><div><p className="max-w-[220px] truncate text-sm font-medium text-foreground">{share.fileName}</p><p className="text-xs text-muted-foreground">{formatBytes(share.size)}</p></div></div></td><td>{formatDate(share.createdAt)}</td><td>{expiryText(share)}</td><td>{share.downloads} / {share.maxDownloads ?? "∞"}</td><td><StatusBadge status={status} /></td><td><Button asChild variant="ghost" size="sm"><Link to="/receipt/$id" params={{ id: share.id }}>View receipt</Link></Button></td><td>{status === "active" && hasOwnerToken(share.id) && <Button variant="ghost" size="icon" aria-label={`Revoke ${share.fileName}`} onClick={() => void handleRevoke(share.id)}><ShieldOff className="h-4 w-4" /></Button>}</td></tr>; })}</tbody></table></div>
              )}
            </>
          )}

          {section === "activity" && (
            <>
              <div className="dashboard-heading-row"><div><p className="dashboard-kicker">AUDIT TRAIL</p><h1 className="dashboard-title">Activity</h1><p className="mt-2 text-sm text-muted-foreground">Server access events authenticated with your owner token.</p></div></div>
              <section className="vault-panel mt-7"><ActivityList rows={activityRows} large /></section>
            </>
          )}

          {section === "receipt" && (
            <>
              <div className="dashboard-heading-row"><div><p className="dashboard-kicker">TRANSPARENCY</p><h1 className="dashboard-title">Privacy receipt</h1><p className="mt-2 text-sm text-muted-foreground">Review the encryption details and server state for each share.</p></div></div>
              {sortedShares.length === 0 ? <section className="vault-panel mt-7"><EmptyState icon={ReceiptText} title="No receipts yet" description="A privacy receipt is created when you encrypt and share a file." action={<Button asChild><Link to="/upload">Encrypt a file</Link></Button>} /></section> : (
                <div className="vault-panel mt-7 overflow-x-auto"><table className="vault-table min-w-[640px]"><thead><tr><th>File</th><th>Created</th><th>Status</th><th>Receipt</th></tr></thead><tbody>{sortedShares.map((share) => <tr key={share.id}><td><p className="text-sm font-medium text-foreground">{share.fileName}</p><p className="text-xs text-muted-foreground">{formatBytes(share.size)}</p></td><td>{formatDateTime(share.createdAt)}</td><td><StatusBadge status={resolveStatus(share)} /></td><td><Button asChild variant="outline" size="sm"><Link to="/receipt/$id" params={{ id: share.id }}>Open receipt <ArrowUpRight className="h-3.5 w-3.5" /></Link></Button></td></tr>)}</tbody></table></div>
              )}
            </>
          )}

          {section === "settings" && (
            <>
              <div className="dashboard-heading-row"><div><p className="dashboard-kicker">PREFERENCES</p><h1 className="dashboard-title">Settings</h1><p className="mt-2 text-sm text-muted-foreground">Your sender index and display preferences.</p></div></div>
              <div className="settings-grid mt-7">
                <section className="vault-panel settings-card"><div className="settings-card-icon"><ShieldCheck className="h-5 w-5" /></div><h2 className="mt-4 text-base font-semibold text-foreground">Zero-knowledge storage</h2><p className="mt-2 text-sm leading-6 text-muted-foreground">Ciphertext is stored on the VaultX backend. This browser keeps only non-secret sender metadata in IndexedDB—no file bytes, decryption keys, or passwords.</p><div className="settings-detail-row"><span>Local index</span><strong>Metadata only</strong></div><div className="settings-detail-row"><span>Connected service</span><strong>{apiConfigured ? "VaultX API" : "Not configured"}</strong></div><div className="settings-detail-row"><span>Indexed shares</span><strong>{shares.length}</strong></div></section>
                <section className="vault-panel settings-card"><div className="settings-card-icon"><Files className="h-5 w-5" /></div><h2 className="mt-4 text-base font-semibold text-foreground">Display preferences</h2><p className="mt-2 text-sm leading-6 text-muted-foreground">Changes apply to this view while it remains open.</p><PreferenceRow title="Compact file rows" description="Reduce the spacing in file lists." checked={compactRows} onChange={setCompactRows} /><PreferenceRow title="Show exact expiry time" description="Use a date and time instead of a relative label." checked={showExactExpiry} onChange={setShowExactExpiry} /></section>
              </div>
              <section className="danger-zone mt-7"><div><h2 className="text-sm font-semibold text-foreground">Remove sender records</h2><p className="mt-1 text-sm text-muted-foreground">Revokes active shares (if you hold the owner token) and removes local sender metadata.</p></div><div className="flex flex-wrap gap-2">{shares.slice(0, 3).map((share) => <Button key={share.id} variant="outline" size="sm" onClick={() => void handleDelete(share.id)}><Trash2 className="h-3.5 w-3.5" /> Remove {share.fileName}</Button>)}</div></section>
            </>
          )}
        </>
      )}
    </DashboardShell>
  );
}

function StatCard({ label, value, icon: Icon, caption }: { label: string; value: number; icon: typeof Files; caption: string }) {
  return <div className="stat-card"><div className="flex items-center justify-between gap-3"><span className="text-sm text-muted-foreground">{label}</span><span className="stat-icon"><Icon className="h-4 w-4" /></span></div><div className="mt-5 font-display text-3xl font-semibold text-foreground">{value}</div><p className="mt-1 text-xs text-muted-foreground">{caption}</p></div>;
}

function PreferenceRow({ title, description, checked, onChange }: { title: string; description: string; checked: boolean; onChange: (checked: boolean) => void }) {
  return <div className="preference-row"><div><p className="text-sm font-medium text-foreground">{title}</p><p className="mt-1 text-xs text-muted-foreground">{description}</p></div><Switch checked={checked} onCheckedChange={onChange} aria-label={title} /></div>;
}

function ShareTable({ shares, compact, expiryText, onRevoke, onDelete }: { shares: VaultShareRecord[]; compact: boolean; expiryText: (share: VaultShareRecord) => string; onRevoke: (id: string) => Promise<void>; onDelete: (id: string) => Promise<void> }) {
  if (!shares.length) return <EmptyState icon={Files} title="Your vault is ready" description="Encrypted shares you upload from this browser will be indexed here." action={<Button asChild><Link to="/upload">Encrypt your first file</Link></Button>} />;
  return <div className="overflow-x-auto"><table className={`vault-table min-w-[650px] ${compact ? "vault-table-compact" : ""}`}><thead><tr><th>File</th><th>Created</th><th>Expiry</th><th>Downloads</th><th>Status</th><th /></tr></thead><tbody>{shares.map((share) => { const status = resolveStatus(share); return <tr key={share.id}><td><div className="flex items-center gap-3"><span className="file-type-icon">{getFileKind(share.fileName)}</span><div><p className="max-w-[220px] truncate text-sm font-medium text-foreground">{share.fileName}</p><p className="text-xs text-muted-foreground">{formatBytes(share.size)}</p></div></div></td><td>{formatDate(share.createdAt)}</td><td>{expiryText(share)}</td><td>{share.downloads} / {share.maxDownloads ?? "∞"}</td><td><StatusBadge status={status} /></td><td><div className="flex items-center justify-end gap-1"><Button asChild variant="ghost" size="icon" aria-label={`Receipt for ${share.fileName}`}><Link to="/receipt/$id" params={{ id: share.id }}><ReceiptText className="h-4 w-4" /></Link></Button>{status === "active" && hasOwnerToken(share.id) && <Button variant="ghost" size="icon" aria-label={`Revoke ${share.fileName}`} onClick={() => void onRevoke(share.id)}><ShieldOff className="h-4 w-4" /></Button>}<Button variant="ghost" size="icon" aria-label={`Remove ${share.fileName}`} onClick={() => void onDelete(share.id)}><Trash2 className="h-4 w-4" /></Button></div></td></tr>; })}</tbody></table></div>;
}

function ActivityList({ rows, large = false }: { rows: (VaultActivity & { fileName: string; id: string })[]; large?: boolean }) {
  if (!rows.length) return <EmptyState icon={Activity} title="No activity yet" description="File shares, downloads, and revocations will appear here." />;
  const labels = { shared: "Encrypted file uploaded", downloaded: "Ciphertext downloaded", revoked: "Share link revoked" };
  return <div className={`activity-list ${large ? "activity-list-large" : ""}`}>{rows.map((row, index) => <div className="activity-row" key={`${row.id}-${row.kind}-${row.at}-${index}`}><span className={`activity-icon activity-${row.kind}`}>{row.kind === "shared" ? <FileKey2 className="h-4 w-4" /> : row.kind === "downloaded" ? <Download className="h-4 w-4" /> : <ShieldOff className="h-4 w-4" />}</span><div className="min-w-0 flex-1"><p className="text-sm font-medium text-foreground">{labels[row.kind]}</p><p className="mt-1 truncate text-xs text-muted-foreground">{row.fileName}</p></div><time className="shrink-0 text-xs text-muted-foreground">{formatDateTime(row.at)}</time></div>)}</div>;
}