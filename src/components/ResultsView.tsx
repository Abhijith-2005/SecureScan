import { useMemo, useState } from 'react';
import { FileText, Search, ShieldCheck } from 'lucide-react';
import {
  ScanRecord,
  SeverityLevel,
  VulnerabilityFinding,
} from '../types/security';
import { SeverityBadge } from './SeverityBadge';
import { SimulationBanner } from './SimulationBanner';

interface ResultsViewProps {
  scans: ScanRecord[];
  findings: VulnerabilityFinding[];
  selectedScanId: string;
  onSelectScan: (scanId: string) => void;
  onOpenReport: (scanId: string) => void;
}

const SEVERITY_FILTERS: ('All' | SeverityLevel)[] = [
  'All',
  'Critical',
  'High',
  'Medium',
  'Low',
];

const SEVERITY_ORDER: Record<SeverityLevel, number> = {
  Critical: 0,
  High: 1,
  Medium: 2,
  Low: 3,
};

export function ResultsView({
  scans,
  findings,
  selectedScanId,
  onSelectScan,
  onOpenReport,
}: ResultsViewProps) {
  const [severityFilter, setSeverityFilter] = useState<'All' | SeverityLevel>(
    'All'
  );
  const [searchQuery, setSearchQuery] = useState('');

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

  const filteredFindings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return scanFindings.filter((f) => {
      const matchesSeverity =
        severityFilter === 'All' || f.severity === severityFilter;
      const matchesQuery =
        !q ||
        f.title.toLowerCase().includes(q) ||
        f.affectedUrl.toLowerCase().includes(q) ||
        f.cweId.toLowerCase().includes(q) ||
        f.owaspCategory.toLowerCase().includes(q) ||
        f.description.toLowerCase().includes(q);
      return matchesSeverity && matchesQuery;
    });
  }, [scanFindings, severityFilter, searchQuery]);

  if (!activeScan) {
    return (
      <div className="space-y-6">
        <SimulationBanner />
        <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-12 text-center">
          <ShieldCheck className="mx-auto h-10 w-10 text-cyan-400" />
          <h2 className="mt-4 font-display text-lg font-semibold text-slate-50">
            No Completed Scans Available
          </h2>
          <p className="mt-2 text-sm text-slate-400">
            Run a simulated scan from the Website Scanner to inspect categorized vulnerability findings.
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <SimulationBanner context="Vulnerability findings below are simulated demonstration outputs categorized by severity, CWE reference, affected endpoint, and remediation guidance." />

      {/* Scan Selector & Summary Toolbar */}
      <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-5">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:gap-4">
            <label
              htmlFor="results-scan-select"
              className="text-xs font-medium text-slate-400 whitespace-nowrap"
            >
              Assessment Record
            </label>
            <select
              id="results-scan-select"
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

          <div className="flex flex-wrap items-center gap-4 text-xs">
            <span className="font-mono text-rose-400 tabular-nums">
              {activeScan.summaryCounts.critical} Critical
            </span>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span className="font-mono text-orange-400 tabular-nums">
              {activeScan.summaryCounts.high} High
            </span>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span className="font-mono text-amber-300 tabular-nums">
              {activeScan.summaryCounts.medium} Medium
            </span>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span className="font-mono text-cyan-300 tabular-nums">
              {activeScan.summaryCounts.low} Low
            </span>

            <button
              type="button"
              onClick={() => onOpenReport(activeScan.id)}
              className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-blue-500 whitespace-nowrap"
            >
              <FileText className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Export PDF Report</span>
            </button>
          </div>
        </div>

        {/* Filter & Search Bar */}
        <div className="mt-5 flex flex-col gap-3 border-t border-slate-800/80 pt-4 md:flex-row md:items-center md:justify-between">
          <div
            role="tablist"
            aria-label="Filter findings by severity"
            className="flex flex-wrap items-center gap-1 rounded-lg border border-slate-800 bg-[#050811] p-1"
          >
            {SEVERITY_FILTERS.map((sev) => {
              const active = severityFilter === sev;
              return (
                <button
                  key={sev}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setSeverityFilter(sev)}
                  className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                    active
                      ? 'bg-blue-600 text-white'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {sev}
                </button>
              );
            })}
          </div>

          <div className="relative w-full md:w-80">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500"
              aria-hidden="true"
            />
            <input
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter by URL, CWE, or keyword..."
              className="w-full rounded-lg border border-slate-700/80 bg-[#050811] py-2 pl-9 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
            />
          </div>
        </div>
      </div>

      {/* Findings List */}
      {filteredFindings.length === 0 ? (
        <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-10 text-center">
          <p className="text-sm font-medium text-slate-200">
            No findings match the current severity or search filter.
          </p>
          <button
            type="button"
            onClick={() => {
              setSeverityFilter('All');
              setSearchQuery('');
            }}
            className="mt-3 text-xs font-medium text-cyan-300 hover:text-cyan-200"
          >
            Reset Filters
          </button>
        </div>
      ) : (
        <div className="space-y-4">
          {filteredFindings.map((finding) => (
            <article
              key={finding.id}
              className="rounded-xl border border-slate-800 bg-[#0B1120] p-6 space-y-4"
            >
              <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                <div>
                  <h3 className="font-display text-base font-semibold text-slate-50">
                    {finding.title}
                  </h3>
                  <div className="mt-1.5 flex flex-wrap items-center gap-x-2.5 gap-y-1 font-mono text-xs text-slate-400">
                    <span>{finding.cweId}</span>
                    <span aria-hidden="true">·</span>
                    <span>{finding.owaspCategory}</span>
                    <span aria-hidden="true">·</span>
                    <span>
                      {finding.httpMethod} ({finding.parameter})
                    </span>
                    <span aria-hidden="true">·</span>
                    <span className="text-cyan-300">Simulated Finding</span>
                  </div>
                </div>
                <SeverityBadge severity={finding.severity} />
              </div>

              <div className="border-t border-slate-800/80 pt-4 space-y-3 text-sm">
                <div>
                  <p className="text-xs font-medium text-slate-400">
                    Affected URL
                  </p>
                  <p className="mt-1 font-mono text-xs text-cyan-300 break-all">
                    {finding.affectedUrl}
                  </p>
                </div>

                <div>
                  <p className="text-xs font-medium text-slate-400">
                    Description
                  </p>
                  <p className="mt-1 leading-relaxed text-slate-300">
                    {finding.description}
                  </p>
                </div>

                <div>
                  <p className="text-xs font-medium text-slate-400">
                    Simulated Evidence
                  </p>
                  <pre className="mt-1 overflow-x-auto rounded-lg border border-slate-800 bg-[#050811] px-3.5 py-2.5 font-mono text-xs text-slate-300">
                    {finding.evidenceSnippet}
                  </pre>
                </div>

                <div>
                  <p className="text-xs font-medium text-emerald-400">
                    Suggested Solution
                  </p>
                  <p className="mt-1 leading-relaxed text-slate-200">
                    {finding.remediation}
                  </p>
                  {finding.remediationCode && (
                    <pre className="mt-2 overflow-x-auto rounded-lg border border-slate-800 bg-[#050811] px-3.5 py-2.5 font-mono text-xs text-cyan-200">
                      {finding.remediationCode}
                    </pre>
                  )}
                </div>
              </div>
            </article>
          ))}
        </div>
      )}
    </div>
  );
}
