import { useMemo, useState } from 'react';
import { CheckCircle2, FileDown, FileText, ShieldAlert } from 'lucide-react';
import { generateScanPdfReport } from '../services/pdfReportGenerator';
import {
  ScanRecord,
  SeverityLevel,
  VulnerabilityFinding,
} from '../types/security';
import { SeverityBadge } from './SeverityBadge';
import { SimulationBanner } from './SimulationBanner';

interface ReportsViewProps {
  scans: ScanRecord[];
  findings: VulnerabilityFinding[];
  selectedScanId: string;
  onSelectScan: (scanId: string) => void;
  onOpenResults: (scanId: string) => void;
}

const SEVERITY_ORDER: Record<SeverityLevel, number> = {
  Critical: 0,
  High: 1,
  Medium: 2,
  Low: 3,
};

function profileLabel(profile: ScanRecord['profile']): string {
  switch (profile) {
    case 'headers':
      return 'Passive Header Audit (Simulated)';
    case 'baseline':
      return 'OWASP Baseline Check (Simulated)';
    case 'full_simulated':
      return 'Full Active Rule Simulation';
  }
}

export function ReportsView({
  scans,
  findings,
  selectedScanId,
  onSelectScan,
  onOpenResults,
}: ReportsViewProps) {
  const [downloadedId, setDownloadedId] = useState<string | null>(null);

  const completedScans = useMemo(
    () => scans.filter((s) => s.status === 'completed'),
    [scans]
  );

  const activeScan = useMemo(() => {
    return (
      completedScans.find((s) => s.id === selectedScanId) ??
      completedScans[0] ??
      null
    );
  }, [completedScans, selectedScanId]);

  const scanFindings = useMemo(() => {
    if (!activeScan) return [];
    return findings
      .filter((f) => f.scanId === activeScan.id)
      .sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
  }, [activeScan, findings]);

  const handleDownloadPdf = () => {
    if (!activeScan) return;
    generateScanPdfReport(activeScan, scanFindings);
    setDownloadedId(activeScan.id);
    window.setTimeout(() => setDownloadedId(null), 4000);
  };

  if (!activeScan) {
    return (
      <div className="space-y-6">
        <SimulationBanner />
        <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-12 text-center">
          <FileText className="mx-auto h-10 w-10 text-cyan-400" />
          <h2 className="mt-4 font-display text-lg font-semibold text-slate-50">
            No Reports Available Yet
          </h2>
          <p className="mt-2 text-sm text-slate-400">
            Complete a simulated scan first to preview and export its PDF security report.
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <SimulationBanner context="Generated PDF deliverables combine an Executive Summary with Full Technical Findings and carry explicit Simulated Assessment disclosures on every page." />

      {/* Top Controls Bar */}
      <div className="flex flex-col gap-4 rounded-xl border border-slate-800 bg-[#0B1120] p-5 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:gap-3">
          <label
            htmlFor="report-scan-select"
            className="text-xs font-medium text-slate-400 whitespace-nowrap"
          >
            Select Scan Report
          </label>
          <select
            id="report-scan-select"
            value={activeScan.id}
            onChange={(e) => onSelectScan(e.target.value)}
            className="rounded-lg border border-slate-700/80 bg-[#050811] px-3 py-2 font-mono text-xs text-slate-100 focus:border-cyan-400 focus:outline-none"
          >
            {completedScans.map((s) => (
              <option key={s.id} value={s.id}>
                {s.id} — {s.targetHostname}
              </option>
            ))}
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={() => onOpenResults(activeScan.id)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#050811] px-4 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/40 whitespace-nowrap"
          >
            <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Inspect Interactive Findings</span>
          </button>

          <button
            type="button"
            onClick={handleDownloadPdf}
            className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-blue-500 whitespace-nowrap"
          >
            <FileDown className="h-4 w-4" aria-hidden="true" />
            <span>Download PDF Report</span>
          </button>
        </div>
      </div>

      {downloadedId === activeScan.id && (
        <div
          role="status"
          className="flex items-center gap-2.5 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200"
        >
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
          <span>
            Downloaded <span className="font-mono">securescan-report-{activeScan.targetHostname}-{activeScan.id}.pdf</span> with Executive Summary and Technical Findings.
          </span>
        </div>
      )}

      {/* Report Document Preview */}
      <div className="rounded-xl border border-slate-800 bg-[#0B1120] overflow-hidden">
        {/* Document Header */}
        <div className="border-b border-slate-800 bg-[#070C18] px-6 py-6 sm:px-8">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
            <div>
              <p className="text-xs font-medium text-cyan-400">
                Simulated Security Assessment Report
              </p>
              <h2 className="mt-1 font-display text-2xl font-bold text-slate-50">
                {activeScan.targetHostname}
              </h2>
              <p className="mt-1 font-mono text-xs text-slate-400 break-all">
                {activeScan.targetUrl} · {activeScan.id}
              </p>
            </div>
            <div className="text-left sm:text-right">
              <p className="text-xs text-slate-400">Composite Risk Score</p>
              <p className="mt-1 font-mono text-3xl font-semibold text-slate-50 tabular-nums">
                {activeScan.riskScore}
                <span className="text-sm font-normal text-slate-400"> / 100</span>
              </p>
            </div>
          </div>
        </div>

        {/* Section 1: Executive Summary */}
        <div className="border-b border-slate-800 px-6 py-6 sm:px-8 space-y-5">
          <h3 className="font-display text-lg font-semibold text-slate-50">
            01. Executive Summary
          </h3>

          <div className="grid grid-cols-1 gap-4 text-xs sm:grid-cols-2 lg:grid-cols-4">
            <div>
              <p className="text-slate-400">Scan Profile</p>
              <p className="mt-1 font-medium text-slate-100">
                {profileLabel(activeScan.profile)}
              </p>
            </div>
            <div>
              <p className="text-slate-400">Completed At</p>
              <p className="mt-1 font-mono text-slate-100 tabular-nums">
                {new Date(activeScan.completedAt).toLocaleString('en-US', {
                  month: 'short',
                  day: '2-digit',
                  year: 'numeric',
                  hour: '2-digit',
                  minute: '2-digit',
                })}
              </p>
            </div>
            <div>
              <p className="text-slate-400">Simulated Scope</p>
              <p className="mt-1 font-mono text-slate-100 tabular-nums">
                {activeScan.totalRequestsSimulated.toLocaleString()} requests · {activeScan.durationSeconds}s
              </p>
            </div>
            <div>
              <p className="text-slate-400">Authorization Attestation</p>
              <p className="mt-1 font-medium text-emerald-300">
                Confirmed by {activeScan.initiatedBy}
              </p>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded-lg border border-slate-800 bg-[#050811] p-4">
              <p className="text-xs font-medium text-rose-400">Critical</p>
              <p className="mt-1 font-mono text-2xl font-semibold text-slate-50 tabular-nums">
                {activeScan.summaryCounts.critical}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#050811] p-4">
              <p className="text-xs font-medium text-orange-400">High</p>
              <p className="mt-1 font-mono text-2xl font-semibold text-slate-50 tabular-nums">
                {activeScan.summaryCounts.high}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#050811] p-4">
              <p className="text-xs font-medium text-amber-300">Medium</p>
              <p className="mt-1 font-mono text-2xl font-semibold text-slate-50 tabular-nums">
                {activeScan.summaryCounts.medium}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#050811] p-4">
              <p className="text-xs font-medium text-cyan-300">Low</p>
              <p className="mt-1 font-mono text-2xl font-semibold text-slate-50 tabular-nums">
                {activeScan.summaryCounts.low}
              </p>
            </div>
          </div>

          <p className="text-sm leading-relaxed text-slate-300">
            This simulated security assessment identified{' '}
            <strong className="text-slate-100">{scanFindings.length} findings</strong>{' '}
            across <span className="font-mono text-slate-100">{activeScan.targetHostname}</span>.
            Engineering teams should prioritize Critical and High severity items impacting input validation, access control, and cross-site scripting before promoting changes to production.
          </p>
        </div>

        {/* Section 2: Full Technical Findings */}
        <div className="px-6 py-6 sm:px-8 space-y-5">
          <div className="flex items-center justify-between">
            <h3 className="font-display text-lg font-semibold text-slate-50">
              02. Full Technical Vulnerability Details
            </h3>
            <span className="font-mono text-xs text-slate-400 tabular-nums">
              {scanFindings.length} Records
            </span>
          </div>

          <div className="divide-y divide-slate-800/80">
            {scanFindings.map((finding, idx) => (
              <div key={finding.id} className="py-5 first:pt-2 last:pb-0 space-y-3">
                <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
                  <div>
                    <h4 className="font-display text-base font-semibold text-slate-100">
                      {String(idx + 1).padStart(2, '0')}. {finding.title}
                    </h4>
                    <p className="mt-1 font-mono text-xs text-slate-400">
                      {finding.cweId} · {finding.owaspCategory} · {finding.httpMethod} ({finding.parameter})
                    </p>
                  </div>
                  <SeverityBadge severity={finding.severity} compact />
                </div>

                <p className="font-mono text-xs text-cyan-300 break-all">
                  Affected Endpoint: {finding.affectedUrl}
                </p>

                <p className="text-sm leading-relaxed text-slate-300">
                  {finding.description}
                </p>

                <div className="rounded-lg border border-slate-800 bg-[#050811] p-3.5 text-xs space-y-2">
                  <p className="font-medium text-emerald-400">Remediation Guidance</p>
                  <p className="leading-relaxed text-slate-200">{finding.remediation}</p>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
