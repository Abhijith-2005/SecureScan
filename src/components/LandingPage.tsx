import { useState } from 'react';
import {
  ArrowRight,
  CheckCircle2,
  Database,
  FileDown,
  Lock,
  Menu,
  Radar,
  Server,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import { motion } from 'motion/react';
import { AppPage } from '../types/security';
import { BrandMark } from './BrandMark';

interface LandingPageProps {
  onNavigate: (page: AppPage) => void;
  isAuthenticated: boolean;
}

const HERO_IMAGE_SRC = '/src/assets/images/hero_security_console_1797348602413.jpg';

export function LandingPage({ onNavigate, isAuthenticated }: LandingPageProps) {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [heroImageError, setHeroImageError] = useState(false);

  const handlePrimaryCta = () => {
    onNavigate(isAuthenticated ? 'dashboard' : 'register');
  };

  const handleSignIn = () => {
    onNavigate(isAuthenticated ? 'dashboard' : 'login');
  };

  return (
    <div className="min-h-screen bg-[#050811] text-slate-200">
      {/* Top Bar Contract: Brand wordmark — 4 nav links — 1 primary CTA */}
      <header className="sticky top-0 z-40 border-b border-slate-800/80 bg-[#050811]/90 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-8 px-6 py-4">
          <BrandMark onClick={() => window.scrollTo({ top: 0, behavior: 'smooth' })} />

          <nav
            aria-label="Primary navigation"
            className="hidden md:flex items-center gap-7 text-sm font-medium text-slate-300"
          >
            <a
              href="#features"
              className="whitespace-nowrap shrink-0 transition-colors hover:text-cyan-300"
            >
              Features
            </a>
            <a
              href="#architecture"
              className="whitespace-nowrap shrink-0 transition-colors hover:text-cyan-300"
            >
              Architecture
            </a>
            <a
              href="#about"
              className="whitespace-nowrap shrink-0 transition-colors hover:text-cyan-300"
            >
              About
            </a>
            <button
              type="button"
              onClick={handleSignIn}
              className="whitespace-nowrap shrink-0 transition-colors hover:text-cyan-300"
            >
              {isAuthenticated ? 'Console' : 'Sign In'}
            </button>
          </nav>

          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={handlePrimaryCta}
              className="hidden sm:inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-sm font-semibold text-white transition-colors duration-150 hover:bg-blue-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 whitespace-nowrap shrink-0"
            >
              <span>{isAuthenticated ? 'Open Dashboard' : 'Get Started'}</span>
              <ArrowRight className="h-4 w-4" aria-hidden="true" />
            </button>

            <button
              type="button"
              onClick={() => setMobileMenuOpen((prev) => !prev)}
              aria-label={mobileMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
              aria-expanded={mobileMenuOpen}
              className="inline-flex h-10 w-10 items-center justify-center rounded-lg border border-slate-800 bg-[#0B1120] text-slate-200 md:hidden"
            >
              {mobileMenuOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
            </button>
          </div>
        </div>

        {/* Mobile Nav Drawer */}
        {mobileMenuOpen && (
          <div className="border-t border-slate-800/80 bg-[#0B1120] px-6 py-4 md:hidden">
            <div className="flex flex-col gap-3 text-sm font-medium">
              <a
                href="#features"
                onClick={() => setMobileMenuOpen(false)}
                className="py-2 text-slate-300 hover:text-cyan-300"
              >
                Features
              </a>
              <a
                href="#architecture"
                onClick={() => setMobileMenuOpen(false)}
                className="py-2 text-slate-300 hover:text-cyan-300"
              >
                Architecture
              </a>
              <a
                href="#about"
                onClick={() => setMobileMenuOpen(false)}
                className="py-2 text-slate-300 hover:text-cyan-300"
              >
                About
              </a>
              <button
                type="button"
                onClick={() => {
                  setMobileMenuOpen(false);
                  handleSignIn();
                }}
                className="py-2 text-left text-slate-300 hover:text-cyan-300"
              >
                {isAuthenticated ? 'Open Console' : 'Sign In'}
              </button>
              <button
                type="button"
                onClick={() => {
                  setMobileMenuOpen(false);
                  handlePrimaryCta();
                }}
                className="mt-1 inline-flex items-center justify-center gap-2 rounded-lg bg-blue-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-blue-500"
              >
                <span>{isAuthenticated ? 'Open Dashboard' : 'Get Started'}</span>
                <ArrowRight className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>
          </div>
        )}
      </header>

      <main>
        {/* Hero Section */}
        <section className="relative border-b border-slate-800/70 bg-gradient-to-b from-[#070D1D] via-[#050811] to-[#050811]">
          <div className="mx-auto max-w-7xl px-6 py-16 lg:py-24">
            <div className="grid grid-cols-1 items-stretch gap-10 lg:grid-cols-12 lg:gap-12">
              <motion.div
                initial={{ opacity: 0, y: 12 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.35, ease: [0.16, 1, 0.3, 1] }}
                className="flex flex-col justify-center lg:col-span-6"
              >
                <p className="text-sm font-medium text-cyan-400">
                  Authorized Web Application Security Testing
                </p>

                <h1 className="mt-4 font-display text-[clamp(2.25rem,4vw,3.65rem)] font-bold leading-[1.08] tracking-tight text-slate-50 text-balance">
                  Find application risks before they reach production.
                </h1>

                <p className="mt-5 max-w-xl text-base leading-relaxed text-slate-300">
                  SecureScan unifies allowlist-verified target scanning, OWASP-categorized vulnerability triage, and structured executive PDF reporting inside a calm, dark-navy security operations workspace.
                </p>

                <div className="mt-8 flex flex-wrap items-center gap-4">
                  <button
                    type="button"
                    onClick={handlePrimaryCta}
                    className="inline-flex items-center gap-2.5 rounded-lg bg-blue-600 px-6 py-3 text-sm font-semibold text-white transition-colors duration-150 hover:bg-blue-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 whitespace-nowrap shrink-0"
                  >
                    <span>{isAuthenticated ? 'Go to Dashboard' : 'Get Started'}</span>
                    <ArrowRight className="h-4 w-4" aria-hidden="true" />
                  </button>

                  <button
                    type="button"
                    onClick={handleSignIn}
                    className="inline-flex items-center gap-2 rounded-lg border border-slate-700/80 bg-[#0B1120] px-5 py-3 text-sm font-medium text-slate-200 transition-colors duration-150 hover:border-cyan-500/50 hover:text-white whitespace-nowrap shrink-0"
                  >
                    <span>{isAuthenticated ? 'Launch Scanner' : 'Sign In with Demo Account'}</span>
                  </button>
                </div>

                <div className="mt-8 flex flex-wrap items-center gap-x-3 gap-y-2 text-xs text-slate-400">
                  <span>OWASP Top 10 Mapped</span>
                  <span aria-hidden="true">·</span>
                  <span>Strict Target Authorization Guard</span>
                  <span aria-hidden="true">·</span>
                  <span>Simulated Demo Mode Active</span>
                </div>
              </motion.div>

              <motion.div
                initial={{ opacity: 0, scale: 0.985 }}
                animate={{ opacity: 1, scale: 1 }}
                transition={{ duration: 0.4, ease: [0.16, 1, 0.3, 1] }}
                className="lg:col-span-6"
              >
                <div className="relative h-full min-h-[280px] overflow-hidden rounded-2xl border border-slate-800 bg-[#0B1120]">
                  {!heroImageError ? (
                    <img
                      src={HERO_IMAGE_SRC}
                      alt="Security operations analyst inspecting web vulnerability telemetry inside a dark navy cybersecurity studio"
                      referrerPolicy="no-referrer"
                      onError={() => setHeroImageError(true)}
                      className="h-full w-full object-cover object-center"
                    />
                  ) : (
                    <div className="flex h-full min-h-[320px] flex-col items-center justify-center bg-gradient-to-br from-[#0B1120] via-[#0F172A] to-[#091A2E] p-8 text-center">
                      <ShieldCheck className="h-12 w-12 text-cyan-400" aria-hidden="true" />
                      <p className="mt-3 font-display text-lg font-semibold text-slate-100">
                        SecureScan Operations Console
                      </p>
                      <p className="mt-1 text-sm text-slate-400">
                        Authorized target validation & OWASP triage workspace
                      </p>
                    </div>
                  )}
                  <div
                    aria-hidden="true"
                    className="pointer-events-none absolute inset-0 bg-gradient-to-t from-[#050811]/85 via-[#050811]/20 to-transparent"
                  />
                  <div className="absolute inset-x-0 bottom-0 p-6">
                    <p className="text-xs font-medium text-cyan-300">
                      Controlled Evaluation Mode
                    </p>
                    <p className="mt-1 text-sm font-medium text-slate-100">
                      Run simulated baseline audits, inspect remediation guidance, and export executive PDF reports.
                    </p>
                  </div>
                </div>
              </motion.div>
            </div>

            {/* 4-Column Proof Strip */}
            <div className="mt-14 grid grid-cols-1 divide-y divide-slate-800/80 rounded-xl border border-slate-800/80 bg-[#0B1120] sm:grid-cols-2 sm:divide-y-0 lg:grid-cols-4 lg:divide-x">
              <div className="p-6">
                <p className="font-mono text-2xl font-semibold text-slate-50 tabular-nums">
                  4 Severities
                </p>
                <p className="mt-1.5 text-sm text-slate-400">
                  Critical, High, Medium, and Low risk triage with CWE mapping
                </p>
              </div>
              <div className="p-6">
                <p className="font-mono text-2xl font-semibold text-cyan-300 tabular-nums">
                  Allowlist-Only
                </p>
                <p className="mt-1.5 text-sm text-slate-400">
                  Private IP blocking and signed authorization attestation required
                </p>
              </div>
              <div className="p-6">
                <p className="font-mono text-2xl font-semibold text-slate-50 tabular-nums">
                  PDF Export
                </p>
                <p className="mt-1.5 text-sm text-slate-400">
                  Downloadable executive summaries paired with technical findings
                </p>
              </div>
              <div className="p-6">
                <p className="font-mono text-2xl font-semibold text-blue-400 tabular-nums">
                  Flask + ZAP
                </p>
                <p className="mt-1.5 text-sm text-slate-400">
                  Service layer & Python backend ready for OWASP ZAP API integration
                </p>
              </div>
            </div>
          </div>
        </section>

        {/* Features Bento Section */}
        <section id="features" className="mx-auto max-w-7xl px-6 py-20">
          <div className="max-w-2xl">
            <p className="text-sm font-medium text-cyan-400">Platform Capabilities</p>
            <h2 className="mt-2 font-display text-3xl font-bold tracking-tight text-slate-50 text-balance">
              Built for repeatable, ethical security verification.
            </h2>
            <p className="mt-3 text-base text-slate-400">
              Every workspace view connects authorization controls directly to clear remediation workflows without noisy dashboards.
            </p>
          </div>

          <div className="mt-10 grid grid-cols-1 gap-6 lg:grid-cols-3">
            {/* Asymmetric wide card 1 */}
            <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-7 lg:col-span-2">
              <div className="flex items-center justify-between gap-4">
                <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-blue-600/15 text-blue-400">
                  <Radar className="h-5 w-5" aria-hidden="true" />
                </div>
                <span className="text-xs font-medium text-slate-400">
                  01 · Target Governance
                </span>
              </div>
              <h3 className="mt-5 font-display text-xl font-semibold text-slate-50">
                Authorized Website Scanner & Progress Telemetry
              </h3>
              <p className="mt-2.5 max-w-2xl text-sm leading-relaxed text-slate-300">
                Validate target URLs against an approved sandbox allowlist or add owned public domains with written authorization confirmation. Private network ranges and loopback addresses are automatically blocked before any simulated stage runs.
              </p>
              <div className="mt-6 grid grid-cols-1 gap-4 border-t border-slate-800/80 pt-5 sm:grid-cols-3">
                <div>
                  <p className="text-xs text-slate-400">Guardrail</p>
                  <p className="mt-1 text-sm font-medium text-slate-100">
                    RFC1918 & Localhost Block
                  </p>
                </div>
                <div>
                  <p className="text-xs text-slate-400">Transparency</p>
                  <p className="mt-1 text-sm font-medium text-slate-100">
                    Explicit Simulated Labeling
                  </p>
                </div>
                <div>
                  <p className="text-xs text-slate-400">Profiles</p>
                  <p className="mt-1 text-sm font-medium text-slate-100">
                    Headers, Baseline & Full
                  </p>
                </div>
              </div>
            </div>

            {/* Card 2 */}
            <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-7">
              <div className="flex items-center justify-between gap-4">
                <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-cyan-500/15 text-cyan-400">
                  <ShieldAlert className="h-5 w-5" aria-hidden="true" />
                </div>
                <span className="text-xs font-medium text-slate-400">
                  02 · Triage
                </span>
              </div>
              <h3 className="mt-5 font-display text-xl font-semibold text-slate-50">
                Actionable Vulnerability Results
              </h3>
              <p className="mt-2.5 text-sm leading-relaxed text-slate-300">
                Inspect findings grouped by Critical, High, Medium, and Low severity with exact affected endpoints, HTTP methods, CWE identifiers, and concrete remediation steps.
              </p>
            </div>

            {/* Card 3 */}
            <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-7">
              <div className="flex items-center justify-between gap-4">
                <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-blue-600/15 text-blue-400">
                  <FileDown className="h-5 w-5" aria-hidden="true" />
                </div>
                <span className="text-xs font-medium text-slate-400">
                  03 · Reporting
                </span>
              </div>
              <h3 className="mt-5 font-display text-xl font-semibold text-slate-50">
                Executive & Technical PDF Reports
              </h3>
              <p className="mt-2.5 text-sm leading-relaxed text-slate-300">
                Compile scan summaries, severity charts, and full technical remediation records into portable `.pdf` assessment reports ready for engineering and compliance stakeholders.
              </p>
            </div>

            {/* Asymmetric wide card 4 */}
            <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-7 lg:col-span-2">
              <div className="flex items-center justify-between gap-4">
                <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-cyan-500/15 text-cyan-400">
                  <Lock className="h-5 w-5" aria-hidden="true" />
                </div>
                <span className="text-xs font-medium text-slate-400">
                  04 · Audit Ledger
                </span>
              </div>
              <h3 className="mt-5 font-display text-xl font-semibold text-slate-50">
                Risk Overview Dashboard & Persistent Scan History
              </h3>
              <p className="mt-2.5 max-w-2xl text-sm leading-relaxed text-slate-300">
                Track total simulated scans, severity breakdowns, and risk score trajectories over time. Reopen any historical assessment record to compare findings or regenerate its PDF report.
              </p>
            </div>
          </div>
        </section>

        {/* Architecture & Backend Readiness Section */}
        <section
          id="architecture"
          className="border-y border-slate-800/70 bg-[#070D1D]"
        >
          <div className="mx-auto max-w-7xl px-6 py-20">
            <div className="grid grid-cols-1 gap-12 lg:grid-cols-12">
              <div className="lg:col-span-5">
                <p className="text-sm font-medium text-cyan-400">
                  Backend-Ready Architecture
                </p>
                <h2 className="mt-2 font-display text-3xl font-bold tracking-tight text-slate-50 text-balance">
                  Engineered for Flask, SQLite, and OWASP ZAP integration.
                </h2>
                <p className="mt-4 text-sm leading-relaxed text-slate-300">
                  In this interactive browser build, all scans run deterministically on realistic simulated data so you can evaluate every workflow immediately without external scanner dependencies. A complete Python Flask + SQLite + OWASP ZAP backend structure is bundled alongside a typed REST adapter.
                </p>
              </div>

              <div className="grid grid-cols-1 gap-5 sm:grid-cols-3 lg:col-span-7">
                <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-6">
                  <Server className="h-5 w-5 text-blue-400" aria-hidden="true" />
                  <h3 className="mt-4 font-display text-base font-semibold text-slate-50">
                    01. Python Flask REST API
                  </h3>
                  <p className="mt-2 text-sm leading-relaxed text-slate-400">
                    Modular blueprints for authentication, allowlist enforcement, scan orchestration, and finding queries.
                  </p>
                </div>

                <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-6">
                  <Database className="h-5 w-5 text-cyan-400" aria-hidden="true" />
                  <h3 className="mt-4 font-display text-base font-semibold text-slate-50">
                    02. SQLite Persistence
                  </h3>
                  <p className="mt-2 text-sm leading-relaxed text-slate-400">
                    Parameterized relational schema storing authorized targets, scan runs, and severity-indexed findings.
                  </p>
                </div>

                <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-6">
                  <ShieldCheck className="h-5 w-5 text-blue-400" aria-hidden="true" />
                  <h3 className="mt-4 font-display text-base font-semibold text-slate-50">
                    03. OWASP ZAP Service
                  </h3>
                  <p className="mt-2 text-sm leading-relaxed text-slate-400">
                    Dedicated ZAP API client service supporting spidering, passive alerts, and scoped active scans.
                  </p>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* About Section */}
        <section id="about" className="mx-auto max-w-7xl px-6 py-20">
          <div className="grid grid-cols-1 items-center gap-10 rounded-2xl border border-slate-800 bg-[#0B1120] p-8 lg:grid-cols-12 lg:p-12">
            <div className="lg:col-span-7">
              <p className="text-sm font-medium text-cyan-400">About SecureScan</p>
              <h2 className="mt-2 font-display text-3xl font-bold tracking-tight text-slate-50 text-balance">
                Responsible web security testing starts with explicit scope.
              </h2>
              <p className="mt-4 text-sm leading-relaxed text-slate-300">
                SecureScan was designed to bridge the gap between complex command-line security tools and clear engineering action. Rather than running opaque probes, every assessment begins with explicit target verification, transparent status tracking, and developer-ready remediation guidance mapped to OWASP Top 10 and CWE standards.
              </p>
              <ul className="mt-6 space-y-2.5 text-sm text-slate-300">
                <li className="flex items-center gap-2.5">
                  <CheckCircle2 className="h-4 w-4 shrink-0 text-cyan-400" aria-hidden="true" />
                  <span>Clear separation between simulated demonstration data and live ZAP execution</span>
                </li>
                <li className="flex items-center gap-2.5">
                  <CheckCircle2 className="h-4 w-4 shrink-0 text-cyan-400" aria-hidden="true" />
                  <span>Built-in SSRF and private-IP protection on target registration</span>
                </li>
                <li className="flex items-center gap-2.5">
                  <CheckCircle2 className="h-4 w-4 shrink-0 text-cyan-400" aria-hidden="true" />
                  <span>Consistent executive and technical PDF deliverables</span>
                </li>
              </ul>
            </div>

            <div className="flex flex-col justify-between rounded-xl border border-slate-800 bg-[#070C18] p-7 lg:col-span-5">
              <div>
                <h3 className="font-display text-lg font-semibold text-slate-50">
                  Explore the Security Workspace
                </h3>
                <p className="mt-2 text-sm leading-relaxed text-slate-400">
                  Create a local analyst account or sign in immediately with the pre-seeded evaluation workspace to inspect simulated scans and download a sample PDF report.
                </p>
              </div>
              <div className="mt-6 flex flex-col gap-3">
                <button
                  type="button"
                  onClick={handlePrimaryCta}
                  className="inline-flex items-center justify-center gap-2 rounded-lg bg-blue-600 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-blue-500"
                >
                  <span>{isAuthenticated ? 'Open Security Dashboard' : 'Create Account'}</span>
                  <ArrowRight className="h-4 w-4" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  onClick={handleSignIn}
                  className="inline-flex items-center justify-center rounded-lg border border-slate-700/80 bg-[#0B1120] px-5 py-2.5 text-sm font-medium text-slate-200 transition-colors hover:border-cyan-500/40 hover:text-white"
                >
                  Sign In to Workspace
                </button>
              </div>
            </div>
          </div>
        </section>
      </main>

      {/* Quiet Footer */}
      <footer className="border-t border-slate-800/80 bg-[#050811]">
        <div className="mx-auto flex max-w-7xl flex-col items-start justify-between gap-6 px-6 py-8 sm:flex-row sm:items-center">
          <div className="flex flex-col gap-1.5">
            <BrandMark />
            <p className="text-xs text-slate-400">
              Authorized Web Application Security Testing Platform · Simulated Evaluation Mode
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-6 text-xs text-slate-400">
            <a href="#features" className="hover:text-slate-200">
              Features
            </a>
            <a href="#architecture" className="hover:text-slate-200">
              Architecture
            </a>
            <a href="#about" className="hover:text-slate-200">
              About
            </a>
            <span>© {new Date().getFullYear()} SecureScan</span>
          </div>
        </div>
      </footer>
    </div>
  );
}
