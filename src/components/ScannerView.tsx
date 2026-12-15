import { FormEvent, useEffect, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  FileText,
  Lock,
  Plus,
  Radar,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { securityApi } from '../services/securityApi';
import {
  AuthorizedTarget,
  ScanProfile,
  ScanRecord,
  TargetValidationResult,
  UserAccount,
} from '../types/security';
import { SimulationBanner } from './SimulationBanner';

interface ScannerViewProps {
  user: UserAccount;
  initialTargetUrl?: string;
  onScanComplete: (scan: ScanRecord) => void;
  onInspectScan: (scanId: string, page: 'results' | 'reports') => void;
}

const SCAN_STAGES = [
  'Allowlist & Scope Verification',
  'Simulated HTTP & TLS Header Audit',
  'Simulated OWASP Top 10 Rule Evaluation',
  'Risk Scoring & Report Compilation',
];

const PROFILE_OPTIONS: {
  id: ScanProfile;
  title: string;
  description: string;
}[] = [
  {
    id: 'headers',
    title: 'Passive Header Audit (Simulated)',
    description: 'Checks simulated CSP, HSTS, cookie flags, and response hardening.',
  },
  {
    id: 'baseline',
    title: 'OWASP Baseline Check (Simulated)',
    description: 'Simulates spider discovery + passive & reflected input baseline rules.',
  },
  {
    id: 'full_simulated',
    title: 'Full Active Rule Simulation',
    description: 'Comprehensive simulated OWASP Top 10 dataset including SQLi & BOLA.',
  },
];

export function ScannerView({
  user,
  initialTargetUrl,
  onScanComplete,
  onInspectScan,
}: ScannerViewProps) {
  const [targets, setTargets] = useState<AuthorizedTarget[]>([]);
  const [targetUrl, setTargetUrl] = useState(
    initialTargetUrl || 'https://staging-portal.acme-fintech.example'
  );
  const [profile, setProfile] = useState<ScanProfile>('baseline');
  const [authorizationConfirmed, setAuthorizationConfirmed] = useState(false);

  const [validation, setValidation] = useState<TargetValidationResult | null>(
    null
  );
  const [customLabel, setCustomLabel] = useState('');
  const [customOwnershipAttested, setCustomOwnershipAttested] = useState(false);
  const [authorizingDomain, setAuthorizingDomain] = useState(false);

  const [scanning, setScanning] = useState(false);
  const [stageIndex, setStageIndex] = useState(0);
  const [progressPct, setProgressPct] = useState(0);
  const [statusMessage, setStatusMessage] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [completedScan, setCompletedScan] = useState<ScanRecord | null>(null);

  useEffect(() => {
    securityApi.listAuthorizedTargets().then(setTargets);
  }, []);

  useEffect(() => {
    if (initialTargetUrl) {
      setTargetUrl(initialTargetUrl);
    }
  }, [initialTargetUrl]);

  useEffect(() => {
    let active = true;
    securityApi.validateTargetUrl(targetUrl).then((res) => {
      if (active) setValidation(res);
    });
    return () => {
      active = false;
    };
  }, [targetUrl, targets]);

  const handleAuthorizeCustomDomain = async () => {
    if (!customOwnershipAttested) {
      setError(
        'Confirm written testing authorization before adding a domain to your allowlist.'
      );
      return;
    }
    setError(null);
    setAuthorizingDomain(true);
    try {
      const added = await securityApi.authorizeCustomTarget(
        targetUrl,
        customLabel,
        user.fullName
      );
      const refreshed = await securityApi.listAuthorizedTargets();
      setTargets(refreshed);
      setTargetUrl(added.url);
      setCustomLabel('');
      setCustomOwnershipAttested(false);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Unable to authorize target.'
      );
    } finally {
      setAuthorizingDomain(false);
    }
  };

  const handleStartScan = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setCompletedScan(null);

    if (!validation?.valid) {
      setError(validation?.reason || 'Enter a valid target URL.');
      return;
    }

    if (!validation.authorized) {
      setError(
        'Only authorized targets are permitted. Select a pre-approved sandbox target or authorize this public domain first.'
      );
      return;
    }

    if (!authorizationConfirmed) {
      setError(
        'Check the authorization confirmation box before initiating a simulated scan.'
      );
      return;
    }

    setScanning(true);
    setProgressPct(5);
    setStageIndex(0);

    try {
      const result = await securityApi.executeSimulatedScan(
        {
          targetUrl,
          profile,
          authorizationConfirmed,
          initiatedBy: user.fullName,
        },
        (idx, pct, msg) => {
          setStageIndex(idx);
          setProgressPct(pct);
          setStatusMessage(msg);
        }
      );
      setCompletedScan(result.scan);
      onScanComplete(result.scan);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Scan execution failed.');
    } finally {
      setScanning(false);
    }
  };

  return (
    <div className="space-y-6">
      <SimulationBanner context="The Website Scanner executes deterministic simulated checks against authorized targets only. Localhost, private subnets, and unverified external hosts are blocked." />

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Scanner Configuration Panel */}
        <form
          onSubmit={handleStartScan}
          className="rounded-xl border border-slate-800 bg-[#0B1120] p-6 space-y-6 lg:col-span-7"
        >
          <div>
            <h2 className="font-display text-lg font-semibold text-slate-50">
              Target URL & Authorization Scope
            </h2>
            <p className="mt-1 text-xs text-slate-400">
              Choose an approved sandbox application or register an authorized staging domain.
            </p>
          </div>

          {/* URL Input */}
          <div>
            <label
              htmlFor="scanner-target-url"
              className="block text-xs font-medium text-slate-300"
            >
              Website Target URL
            </label>
            <div className="mt-1.5 flex flex-col gap-3 sm:flex-row">
              <input
                id="scanner-target-url"
                type="url"
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                disabled={scanning}
                placeholder="https://staging.yourdomain.example"
                className="flex-1 rounded-lg border border-slate-700/80 bg-[#050811] px-3.5 py-2.5 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none disabled:opacity-60"
              />
              <button
                type="submit"
                disabled={
                  scanning ||
                  !validation?.valid ||
                  !validation?.authorized ||
                  !authorizationConfirmed
                }
                className="inline-flex items-center justify-center gap-2 rounded-lg bg-blue-600 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-blue-500 disabled:cursor-not-allowed disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <Radar className="h-4 w-4" aria-hidden="true" />
                <span>{scanning ? 'Scanning...' : 'Scan Target'}</span>
              </button>
            </div>

            {/* Live Policy Feedback */}
            {validation && (
              <div className="mt-2.5 flex items-start gap-2 text-xs">
                {validation.valid && validation.authorized ? (
                  <>
                    <CheckCircle2
                      className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400"
                      aria-hidden="true"
                    />
                    <span className="text-emerald-300">
                      Authorized Target Verified ({validation.matchedTarget?.label})
                    </span>
                  </>
                ) : (
                  <>
                    <Lock
                      className="mt-0.5 h-4 w-4 shrink-0 text-amber-400"
                      aria-hidden="true"
                    />
                    <span className="text-amber-300">{validation.reason}</span>
                  </>
                )}
              </div>
            )}
          </div>

          {/* Inline Custom Domain Authorization Gate (only when valid public domain is not yet allowlisted) */}
          {validation && validation.valid && !validation.authorized && (
            <div className="rounded-xl border border-cyan-500/30 bg-[#070C18] p-4 space-y-3">
              <div className="flex items-center gap-2 text-xs font-semibold text-cyan-300">
                <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                <span>Authorize Custom Public Domain</span>
              </div>
              <p className="text-xs leading-relaxed text-slate-300">
                To add <span className="font-mono text-slate-100">{validation.hostname}</span> to your verified testing allowlist, provide a target label and attest written authorization.
              </p>
              <input
                type="text"
                value={customLabel}
                onChange={(e) => setCustomLabel(e.target.value)}
                placeholder="Target label (e.g., Customer Staging Web)"
                className="w-full rounded-lg border border-slate-700/80 bg-[#050811] px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
              />
              <label className="flex items-start gap-2.5 text-xs text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={customOwnershipAttested}
                  onChange={(e) => setCustomOwnershipAttested(e.target.checked)}
                  className="mt-0.5 h-4 w-4 rounded border-slate-600 bg-[#050811] accent-blue-600"
                />
                <span>
                  I hold explicit written permission from the domain owner to include{' '}
                  <span className="font-mono text-slate-100">{validation.hostname}</span>{' '}
                  in authorized security testing.
                </span>
              </label>
              <button
                type="button"
                onClick={handleAuthorizeCustomDomain}
                disabled={authorizingDomain || !customOwnershipAttested}
                className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3.5 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/20 disabled:opacity-50"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                <span>
                  {authorizingDomain ? 'Verifying...' : 'Add to Authorized Allowlist'}
                </span>
              </button>
            </div>
          )}

          {/* Scan Profile Selection */}
          <div>
            <p className="text-xs font-medium text-slate-300">
              Simulated Scan Profile
            </p>
            <div className="mt-2 grid grid-cols-1 gap-3 sm:grid-cols-3">
              {PROFILE_OPTIONS.map((opt) => {
                const selected = profile === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    disabled={scanning}
                    onClick={() => setProfile(opt.id)}
                    className={`rounded-lg border p-3.5 text-left transition-colors ${
                      selected
                        ? 'border-cyan-400/60 bg-blue-600/10'
                        : 'border-slate-800 bg-[#070C18] hover:border-slate-700'
                    }`}
                  >
                    <p className="text-xs font-semibold text-slate-100">
                      {opt.title}
                    </p>
                    <p className="mt-1.5 text-[11px] leading-relaxed text-slate-400">
                      {opt.description}
                    </p>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Mandatory Authorization Checkbox */}
          <div className="border-t border-slate-800/80 pt-4">
            <label className="flex items-start gap-3 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={authorizationConfirmed}
                onChange={(e) => setAuthorizationConfirmed(e.target.checked)}
                disabled={scanning}
                className="mt-0.5 h-4 w-4 rounded border-slate-600 bg-[#050811] accent-blue-600"
              />
              <span className="leading-relaxed">
                I confirm this target is explicitly authorized for security testing and understand SecureScan executes a{' '}
                <strong className="text-cyan-300">simulated assessment</strong> in this environment.
              </span>
            </label>
          </div>

          {error && (
            <div
              role="alert"
              className="flex items-start gap-2.5 rounded-lg border border-rose-500/35 bg-rose-500/10 px-3.5 py-3 text-xs text-rose-200"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
              <span>{error}</span>
            </div>
          )}
        </form>

        {/* Right Column: Allowlist & Live Progress */}
        <div className="space-y-6 lg:col-span-5">
          {/* Scan Progress Indicator */}
          <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-6">
            <div className="flex items-center justify-between gap-2">
              <h2 className="font-display text-base font-semibold text-slate-50">
                Scan Execution Status
              </h2>
              <span className="font-mono text-xs text-cyan-300 tabular-nums">
                {scanning ? `${progressPct}%` : completedScan ? '100%' : 'Idle'}
              </span>
            </div>

            <div className="mt-4 h-2 w-full overflow-hidden rounded-full bg-slate-900">
              <div
                className="h-full rounded-full bg-gradient-to-r from-blue-600 to-cyan-400 transition-all duration-300"
                style={{
                  width: `${scanning ? progressPct : completedScan ? 100 : 0}%`,
                }}
              />
            </div>

            <p className="mt-3 text-xs text-slate-400">
              {scanning
                ? statusMessage
                : completedScan
                  ? `Simulated scan ${completedScan.id} completed for ${completedScan.targetHostname}.`
                  : 'Select an authorized target and confirm permission to begin.'}
            </p>

            <ol className="mt-5 space-y-2.5">
              {SCAN_STAGES.map((stage, idx) => {
                const isDone =
                  completedScan !== null || (scanning && idx < stageIndex);
                const isCurrent = scanning && idx === stageIndex;
                return (
                  <li
                    key={stage}
                    className={`flex items-center justify-between rounded-lg border px-3 py-2 text-xs ${
                      isCurrent
                        ? 'border-cyan-500/50 bg-cyan-500/10 text-cyan-200'
                        : isDone
                          ? 'border-emerald-500/30 bg-emerald-500/5 text-emerald-300'
                          : 'border-slate-800/80 bg-[#070C18] text-slate-400'
                    }`}
                  >
                    <span>
                      {String(idx + 1).padStart(2, '0')}. {stage}
                    </span>
                    <span className="font-mono text-[11px]">
                      {isDone ? 'Done' : isCurrent ? 'Running' : 'Queued'}
                    </span>
                  </li>
                );
              })}
            </ol>

            {completedScan && (
              <div className="mt-5 flex flex-wrap gap-3 border-t border-slate-800 pt-4">
                <button
                  type="button"
                  onClick={() => onInspectScan(completedScan.id, 'results')}
                  className="inline-flex flex-1 items-center justify-center gap-2 rounded-lg bg-blue-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-blue-500"
                >
                  <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>View Vulnerability Results</span>
                </button>
                <button
                  type="button"
                  onClick={() => onInspectScan(completedScan.id, 'reports')}
                  className="inline-flex flex-1 items-center justify-center gap-2 rounded-lg border border-slate-700 bg-[#070C18] px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/40"
                >
                  <FileText className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Open PDF Report</span>
                </button>
              </div>
            )}
          </div>

          {/* Approved Target Allowlist */}
          <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-6">
            <h2 className="font-display text-base font-semibold text-slate-50">
              Verified Target Allowlist
            </h2>
            <p className="mt-1 text-xs text-slate-400">
              Click any approved target below to load it into the scanner.
            </p>
            <div className="mt-4 space-y-2">
              {targets.map((tgt) => {
                const isSelected =
                  targetUrl.trim().toLowerCase() === tgt.url.toLowerCase();
                return (
                  <button
                    key={tgt.id}
                    type="button"
                    disabled={scanning}
                    onClick={() => setTargetUrl(tgt.url)}
                    className={`w-full rounded-lg border px-3.5 py-2.5 text-left transition-colors ${
                      isSelected
                        ? 'border-cyan-400/50 bg-blue-600/10'
                        : 'border-slate-800 bg-[#070C18] hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-slate-100 truncate">
                        {tgt.label}
                      </span>
                      <span className="text-[11px] text-cyan-300 whitespace-nowrap">
                        {tgt.verificationMethod === 'preset_sandbox'
                          ? 'Sandbox'
                          : 'Attested'}
                      </span>
                    </div>
                    <p className="mt-1 font-mono text-[11px] text-slate-400 truncate">
                      {tgt.url}
                    </p>
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
