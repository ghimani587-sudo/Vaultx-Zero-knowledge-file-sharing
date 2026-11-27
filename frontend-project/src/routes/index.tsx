import { createFileRoute, Link } from "@tanstack/react-router";
import {
  ArrowRight,
  ArrowUpRight,
  FileKey2,
  Fingerprint,
  LockKeyhole,
  ShieldCheck,
  TimerReset,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  Eyebrow,
  PublicHeader,
  SecurityArchitecture,
  SectionHeading,
  VaultxFooter,
  VaultxLogo,
} from "@/components/vaultx/shared";

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "VAULTX — Your Data. Your Keys. Your Control." },
      { name: "description", content: "Share sensitive files with real browser-side AES-256-GCM encryption and controls that keep your key out of the server path." },
      { property: "og:title", content: "VAULTX — Private file sharing, redefined" },
      { property: "og:description", content: "Encrypt files in your browser, then share with control over expiry and access." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: LandingPage,
});

function HeroVisualization() {
  return (
    <div className="hero-visual" aria-label="Illustration of browser-side file encryption and secure link creation">
      <div className="hero-visual-topline">
        <span className="inline-flex items-center gap-2"><span className="signal-dot" /> PRIVATE TRANSFER</span>
        <span>FLOW 01 / 03</span>
      </div>
      <div className="visual-flow">
        <div className="visual-document">
          <div className="visual-file-icon"><FileKey2 className="h-5 w-5" /></div>
          <div className="visual-file-lines"><i /><i /><i /></div>
          <span className="visual-file-name">confidential.pdf</span>
          <span className="visual-file-meta">Original · stays in browser</span>
        </div>
        <div className="visual-encryption">
          <span className="encryption-ring"><LockKeyhole className="h-6 w-6" /></span>
          <span>ENCRYPT</span>
          <span className="text-vault-cyan">AES-256-GCM</span>
        </div>
        <div className="visual-cipher" aria-hidden="true">
          <div className="cipher-header"><span className="cipher-symbol">01</span><span>ENCRYPTED</span></div>
          <div className="cipher-lines"><i /><i /><i /><i /><i /><i /><i /><i /><i /><i /><i /><i /></div>
          <span className="cipher-lock"><ShieldCheck className="h-5 w-5" /></span>
        </div>
        <div className="visual-link-output">
          <span className="link-output-icon"><LockKeyhole className="h-4 w-4" /></span>
          <div><span className="block text-[11px] font-semibold text-foreground">Secure link created</span><span className="mt-1 block text-[10px] text-muted-foreground">Key stays in your fragment</span></div>
          <ArrowUpRight className="ml-auto h-4 w-4 text-vault-cyan" />
        </div>
      </div>
      <div className="hero-visual-footer">
        <span><span className="inline-block h-1.5 w-1.5 rounded-full bg-vault-good" /> KEY NEVER SENT</span>
        <span>LOCAL DEMO · NO SERVER</span>
      </div>
      <div className="visual-side-note"><Fingerprint className="h-4 w-4" /><span>CLIENT-SIDE<br />BY DESIGN</span></div>
    </div>
  );
}

function LandingPage() {
  const steps = [
    { number: "01", title: "Select", icon: FileKey2, description: "Choose a sensitive document. It stays on your device while you set its access rules.", detail: "Up to 25 MB · common file types" },
    { number: "02", title: "Encrypt", icon: LockKeyhole, description: "Web Crypto encrypts the file in this browser before encrypted bytes are saved locally.", detail: "AES-256-GCM · key stays client-side" },
    { number: "03", title: "Share", icon: ShieldCheck, description: "Copy a private link with expiry, download limits, and optional password protection.", detail: "Link key stays after the # · no server" },
  ];

  return (
    <div className="min-h-screen bg-background">
      <PublicHeader />
      <main>
        <section className="landing-hero page-wrap">
          <div className="hero-copy">
            <Eyebrow><span className="eyebrow-dot" /> PRIVATE FILE SHARING · REDEFINED</Eyebrow>
            <h1 className="mt-7 max-w-2xl font-display text-5xl font-semibold leading-[1.08] text-foreground md:text-6xl">
              Your Files Deserve <span className="text-gradient">More Than a Link.</span>
            </h1>
            <p className="mt-6 max-w-xl text-base leading-7 text-muted-foreground md:text-lg">
              Share sensitive documents with confidence. Encrypt files directly in your browser and keep your encryption key out of the server path.
            </p>
            <div className="mt-8 flex flex-wrap items-center gap-3">
              <Button asChild size="lg" className="h-11 px-5 shadow-none">
                <Link to="/upload">Secure your files <ArrowRight className="h-4 w-4" /></Link>
              </Button>
              <Button asChild variant="outline" size="lg" className="h-11 border-border/80 bg-transparent px-5">
                <a href="#security">Explore security <ArrowUpRight className="h-4 w-4" /></a>
              </Button>
            </div>
            <div className="mt-8 flex flex-wrap items-center gap-x-5 gap-y-2 text-xs text-muted-foreground">
              <span className="inline-flex items-center gap-2"><span className="text-vault-good"><ShieldCheck className="h-4 w-4" /></span>No account required</span>
              <span className="inline-flex items-center gap-2"><span className="text-vault-cyan"><LockKeyhole className="h-4 w-4" /></span>Encrypted in browser</span>
            </div>
          </div>
          <HeroVisualization />
        </section>

        <div className="trust-strip">
          <div className="page-wrap flex flex-wrap items-center justify-center gap-x-8 gap-y-4 py-5 md:justify-between">
            <span className="trust-strip-label">BUILT AROUND YOUR PRIVACY</span>
            <span><LockKeyhole />AES-256-GCM</span>
            <span><Fingerprint />Browser-side encryption</span>
            <span><TimerReset />Expiring links</span>
            <span><ShieldCheck />Access control</span>
          </div>
        </div>

        <section id="product" className="page-wrap section-space">
          <div className="product-intro-grid">
            <SectionHeading
              eyebrow="A BETTER HANDOFF"
              title="Keep control after you press send."
              description="A file link should work around your privacy—not ask you to trade it away. Set how long it lasts and who can open it."
            />
            <div className="product-note">
              <div className="product-note-icon"><ShieldCheck className="h-5 w-5" /></div>
              <div><p className="text-sm font-semibold text-foreground">Private by construction</p><p className="mt-1 text-sm leading-6 text-muted-foreground">This preview keeps encrypted bytes on this device. Cross-device delivery needs a connected file service.</p></div>
            </div>
          </div>
          <div className="product-feature-grid">
            <article className="product-feature">
              <div className="feature-index">01 <LockKeyhole className="h-4 w-4" /></div>
              <h3>Encrypt before sharing</h3>
              <p>Real AES-256-GCM runs through Web Crypto. Your original file isn't sent by this preview.</p>
            </article>
            <article className="product-feature">
              <div className="feature-index">02 <TimerReset className="h-4 w-4" /></div>
              <h3>Set a clear boundary</h3>
              <p>Choose a one-hour, one-day, or seven-day expiry and cap the number of downloads.</p>
            </article>
            <article className="product-feature">
              <div className="feature-index">03 <Fingerprint className="h-4 w-4" /></div>
              <h3>Keep the key with you</h3>
              <p>The secret lives after the link's # symbol. Browsers don't send URL fragments in requests.</p>
            </article>
          </div>
        </section>

        <section id="how-it-works" className="section-band section-space">
          <div className="page-wrap">
            <SectionHeading
              centered
              eyebrow="A SIMPLE, PRIVATE FLOW"
              title="From file to trusted handoff."
              description="Three steps. No mystery transfer through a service you can't inspect."
            />
            <div className="steps-grid mt-14">
              {steps.map(({ number, title, icon: Icon, description, detail }) => (
                <article className="step-item" key={number}>
                  <div className="step-top"><span className="step-number">{number}</span><Icon className="h-5 w-5 text-vault-cyan" /></div>
                  <h3 className="mt-7 font-display text-xl font-semibold text-foreground">{title}</h3>
                  <p className="mt-3 text-sm leading-6 text-muted-foreground">{description}</p>
                  <div className="mt-6 border-t border-border pt-4 text-xs text-vault-cyan">{detail}</div>
                </article>
              ))}
            </div>
            <div className="mt-9 text-center">
              <Button asChild variant="outline" className="border-border/80 bg-transparent">
                <Link to="/upload">Start a secure handoff <ArrowRight className="h-4 w-4" /></Link>
              </Button>
            </div>
          </div>
        </section>

        <section id="security" className="page-wrap section-space">
          <div className="security-section-head">
            <SectionHeading
              eyebrow="THE SECURITY MODEL"
              title="Privacy isn't a promise. It's an architecture."
              description="See the file from each side of the handoff. This preview demonstrates browser encryption; it does not claim a verified or connected server."
            />
            <div className="security-mark"><ShieldCheck className="h-7 w-7" /><span>ZERO-KNOWLEDGE<br />DESIGN INTENT</span></div>
          </div>
          <div className="mt-10"><SecurityArchitecture /></div>
        </section>

        <section className="final-cta-band">
          <div className="page-wrap flex flex-col items-start justify-between gap-6 py-12 md:flex-row md:items-center md:py-14">
            <div>
              <Eyebrow>YOUR NEXT SHARE CAN BE DIFFERENT</Eyebrow>
              <h2 className="mt-3 font-display text-3xl font-semibold text-foreground">Your Data. Your Keys. Your Control.</h2>
              <p className="mt-2 text-sm text-muted-foreground">Try the local encrypted handoff in this browser.</p>
            </div>
            <Button asChild size="lg" className="h-11 px-5 shadow-none"><Link to="/upload">Create a secure link <ArrowRight className="h-4 w-4" /></Link></Button>
          </div>
        </section>
      </main>
      <VaultxFooter />
    </div>
  );
}