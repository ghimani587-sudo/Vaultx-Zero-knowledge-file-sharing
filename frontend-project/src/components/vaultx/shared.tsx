import { Link } from "@tanstack/react-router";
import {
  Activity,
  ArrowDownToLine,
  FileKey2,
  Files,
  LayoutDashboard,
  LockKeyhole,
  ReceiptText,
  Settings2,
  Shield,
  ShieldCheck,
  Share2,
  type LucideIcon,
} from "lucide-react";
import { useState, type ReactNode } from "react";

import { Button } from "@/components/ui/button";
import type { ShareStatus } from "@/lib/vaultx";

export function VaultxLogo({ compact = false }: { compact?: boolean }) {
  return (
    <span className="inline-flex items-center gap-3" aria-label="VAULTX">
      <span className="vaultx-mark" aria-hidden="true">
        <Shield className="h-8 w-8" strokeWidth={1.7} />
        <LockKeyhole className="vaultx-mark-lock h-3.5 w-3.5" strokeWidth={2} />
      </span>
      {!compact && (
        <span className="font-display text-[15px] font-bold tracking-[0.16em] text-foreground">
          VAULTX
        </span>
      )}
    </span>
  );
}

export function PublicHeader() {
  return (
    <header className="public-header">
      <div className="page-wrap flex h-[76px] items-center justify-between gap-5">
        <Link to="/" aria-label="VAULTX home" className="shrink-0">
          <VaultxLogo />
        </Link>
        <nav aria-label="Main navigation" className="hidden items-center gap-8 md:flex">
          <a className="nav-link" href="#product">Product</a>
          <a className="nav-link" href="#how-it-works">How it works</a>
          <a className="nav-link" href="#security">Security</a>
        </nav>
        <div className="flex items-center gap-2 sm:gap-3">
          <Button asChild variant="ghost" size="sm" className="hidden text-muted-foreground sm:inline-flex">
            <Link to="/dashboard">Dashboard</Link>
          </Button>
          <Button asChild size="sm" className="shadow-none">
            <Link to="/upload">Get started</Link>
          </Button>
        </div>
      </div>
    </header>
  );
}

export function Eyebrow({ children }: { children: ReactNode }) {
  return <div className="eyebrow">{children}</div>;
}

export function SectionHeading({
  eyebrow,
  title,
  description,
  centered = false,
}: {
  eyebrow: string;
  title: string;
  description?: string;
  centered?: boolean;
}) {
  return (
    <div className={centered ? "mx-auto max-w-2xl text-center" : "max-w-2xl"}>
      <Eyebrow>{eyebrow}</Eyebrow>
      <h2 className="mt-4 font-display text-3xl font-semibold leading-tight text-foreground md:text-4xl">
        {title}
      </h2>
      {description && <p className="mt-4 leading-7 text-muted-foreground">{description}</p>}
    </div>
  );
}

export function StatusBadge({ status }: { status: ShareStatus }) {
  const labels: Record<ShareStatus, string> = {
    active: "Active",
    expired: "Expired",
    revoked: "Revoked",
    exhausted: "Limit reached",
    missing: "Unavailable",
  };
  return <span className={`status-badge status-${status}`}>{labels[status]}</span>;
}

export function EmptyState({
  icon: Icon = Files,
  title,
  description,
  action,
}: {
  icon?: LucideIcon;
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="empty-state">
      <div className="empty-state-icon"><Icon className="h-5 w-5" /></div>
      <h3 className="mt-4 font-semibold text-foreground">{title}</h3>
      <p className="mt-2 max-w-sm text-sm leading-6 text-muted-foreground">{description}</p>
      {action && <div className="mt-5">{action}</div>}
    </div>
  );
}

export type DashboardSection = "overview" | "files" | "links" | "activity" | "receipt" | "settings";

const dashboardNavigation: { id: DashboardSection; label: string; icon: LucideIcon }[] = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "files", label: "My files", icon: Files },
  { id: "links", label: "Shared links", icon: Share2 },
  { id: "activity", label: "Activity", icon: Activity },
  { id: "receipt", label: "Privacy receipt", icon: ReceiptText },
  { id: "settings", label: "Settings", icon: Settings2 },
];

export function DashboardShell({
  activeSection,
  onSectionChange,
  children,
}: {
  activeSection: DashboardSection;
  onSectionChange: (section: DashboardSection) => void;
  children: ReactNode;
}) {
  const renderNavigation = (mobile = false) => (
    <nav aria-label="Vault navigation" className={mobile ? "mobile-dashboard-nav" : "space-y-1"}>
      {dashboardNavigation.map(({ id, label, icon: Icon }) => (
        <Button
          key={id}
          type="button"
          variant="ghost"
          size="sm"
          onClick={() => onSectionChange(id)}
          aria-current={activeSection === id ? "page" : undefined}
          className={`dashboard-nav-item ${activeSection === id ? "dashboard-nav-active" : ""} ${mobile ? "shrink-0" : "w-full justify-start"}`}
        >
          <Icon className="h-4 w-4" />
          {label}
        </Button>
      ))}
    </nav>
  );

  return (
    <div className="dashboard-shell">
      <aside className="dashboard-sidebar">
        <Link to="/" aria-label="VAULTX home" className="mb-10 inline-flex">
          <VaultxLogo />
        </Link>
        <div className="mb-3 px-3 text-[11px] font-semibold uppercase tracking-[0.14em] text-muted-foreground">
          Workspace
        </div>
        {renderNavigation()}
        <div className="mt-auto border-t border-border pt-5">
          <div className="flex items-center gap-3 rounded-md border border-border/70 bg-card/60 p-3">
            <span className="grid h-9 w-9 shrink-0 place-items-center rounded-md bg-accent text-accent-foreground">
              <ShieldCheck className="h-4 w-4" />
            </span>
            <div className="min-w-0">
              <p className="text-xs font-semibold text-foreground">Local vault</p>
              <p className="mt-1 text-[11px] text-muted-foreground">This browser only</p>
            </div>
          </div>
        </div>
      </aside>
      <div className="dashboard-main">
        <div className="dashboard-topbar">
          <Link to="/" aria-label="VAULTX home" className="lg:hidden">
            <VaultxLogo />
          </Link>
          <div className="hidden items-center gap-2 text-sm text-muted-foreground lg:flex">
            <span>Personal workspace</span><span className="text-border">/</span><span className="text-foreground">{dashboardNavigation.find((item) => item.id === activeSection)?.label}</span>
          </div>
          <span className="flex-1 lg:hidden" />
          <Button asChild size="sm" className="shadow-none">
            <Link to="/upload"><ArrowDownToLine className="h-4 w-4" /> Secure upload</Link>
          </Button>
        </div>
        <div className="border-b border-border lg:hidden">{renderNavigation(true)}</div>
        <main className="dashboard-content">{children}</main>
      </div>
    </div>
  );
}

export function SecurityArchitecture() {
  const [view, setView] = useState<"server" | "user">("server");
  return (
    <div className="architecture-panel">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-border/80 px-5 py-4 md:px-7">
        <div>
          <p className="text-sm font-semibold text-foreground">A different view of the same handoff</p>
          <p className="mt-1 text-xs text-muted-foreground">Illustrative architecture · not an independent security audit</p>
        </div>
        <div className="inline-flex rounded-md border border-border bg-background/60 p-1" role="group" aria-label="Choose architecture view">
          <Button type="button" size="sm" variant={view === "server" ? "secondary" : "ghost"} onClick={() => setView("server")}>Server view</Button>
          <Button type="button" size="sm" variant={view === "user" ? "secondary" : "ghost"} onClick={() => setView("user")}>User view</Button>
        </div>
      </div>
      <div className="architecture-flow" aria-label="Sender browser to recipient browser through local encryption and a future server">
        <div className="architecture-node">
          <span className="architecture-node-icon"><FileKey2 className="h-5 w-5" /></span>
          <span className="text-sm font-semibold text-foreground">Sender browser</span>
          <span className="text-xs text-muted-foreground">Original file</span>
        </div>
        <span className="architecture-connector" aria-hidden="true" />
        <div className="architecture-node architecture-node-accent">
          <span className="architecture-node-icon"><LockKeyhole className="h-5 w-5" /></span>
          <span className="text-sm font-semibold text-foreground">AES-256-GCM</span>
          <span className="text-xs text-muted-foreground">Encrypts locally</span>
        </div>
        <span className="architecture-connector" aria-hidden="true" />
        <div className="architecture-node architecture-node-future">
          <span className="architecture-node-icon"><Shield className="h-5 w-5" /></span>
          <span className="text-sm font-semibold text-foreground">Server</span>
          <span className="text-xs text-muted-foreground">Not connected</span>
        </div>
        <span className="architecture-connector" aria-hidden="true" />
        <div className="architecture-node">
          <span className="architecture-node-icon"><ShieldCheck className="h-5 w-5" /></span>
          <span className="text-sm font-semibold text-foreground">Receiver browser</span>
          <span className="text-xs text-muted-foreground">Decrypts locally</span>
        </div>
      </div>
      <div className="architecture-detail">
        {view === "server" ? (
          <div className="flex min-w-0 items-start gap-3">
            <span className="mt-0.5 rounded-md bg-accent p-2 text-accent-foreground"><Shield className="h-4 w-4" /></span>
            <div className="min-w-0">
              <p className="text-sm font-semibold text-foreground">What a future server would receive</p>
              <p className="mt-1 text-sm leading-6 text-muted-foreground">Only encrypted bytes and non-secret link settings. In this preview, no server is connected and no file is uploaded.</p>
              <code className="mt-3 block overflow-hidden text-ellipsis rounded-md border border-border bg-background/70 px-3 py-2 font-mono text-xs text-vault-cyan">dGhpcy1pcy1hLWZ1dHVyZS1zZXJ2ZXItdmlldw==</code>
            </div>
          </div>
        ) : (
          <div className="flex min-w-0 items-start gap-3">
            <span className="mt-0.5 rounded-md bg-accent p-2 text-accent-foreground"><FileKey2 className="h-4 w-4" /></span>
            <div className="min-w-0">
              <p className="text-sm font-semibold text-foreground">What the sender and recipient see</p>
              <p className="mt-1 text-sm leading-6 text-muted-foreground">The readable file exists in the sender's browser before encryption and in the recipient's browser after decryption. The key stays in the link fragment.</p>
              <div className="mt-3 inline-flex items-center gap-2 rounded-md border border-border bg-background/70 px-3 py-2 text-xs text-muted-foreground"><FileKey2 className="h-4 w-4 text-vault-cyan" /> Private document · readable in browser only</div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

export function VaultxFooter() {
  return (
    <footer className="border-t border-border/70">
      <div className="page-wrap flex flex-col gap-4 py-7 text-xs text-muted-foreground sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center gap-3"><VaultxLogo /><span>© 2026 VAULTX</span></div>
        <span>Your data. Your keys. Your control.</span>
      </div>
    </footer>
  );
}