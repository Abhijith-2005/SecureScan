import { useMemo } from 'react';
import { ArrowUpRight, FileText, Radar, ShieldAlert } from 'lucide-react';
import { AppPage, ScanRecord, VulnerabilityFinding } from '../types/security';
import { SimulationBanner } from './SimulationBanner';

interface DashboardViewProps {
  scans: ScanRecord[];
  findings: VulnerabilityFinding[];
  onNavigate: (page: AppPage) => void;
  onInspectScan: (scanId: string, targetPage: 'results' | 'reports') => void;
}

export function DashboardView({
  scans,
  findings,
  onNavigate,
  onInspectScan,
}: DashboardViewProps) {
  const completedScans = useMemo(
    () => scans.filter((s) => s.status === 'completed'),
    [scans]
  );

  const severityTotals = useMemo(() => {
    return findings.reduce(
      (acc, f) => {
        if (f.severity === 'Critical') acc.critical += 1;
        else if (f.severity === 'High') acc.high += 1;
        else if (f.severity === 'Medium') acc.medium += 1;
        else acc.low += 1;
        return acc;
      },
      { critical: 0, high: 0, medium: 0, low: 0 }
    );
  }, [findings]);

  const totalVulnerabilities = findings.length;
  const highAndCritical = severityTotals.critical + severityTotals.high;
  const mediumAndLow = severityTotals.medium + severityTotals.low;

  const recentScans = useMemo(() => scans.slice(0, 5), [scans]);
  const chartScans = useMemo(
    () => [...completedScans].slice(0, 6).reverse(),
    [completedScans]
  );

  // Donut arc calculations
  const donutSegments = useMemo(() => {
    const total = Math.max(1, totalVulnerabilities);
    const items = [
      { label: 'Critical', count: severityTotals.critical, color: '#F43F5E' },
      { label: 'High', count: severityTotals.high, color: '#F97316' },
      { label: 'Medium', count: severityTotals.medium, color: '#F59E0B' },
      { label: 'Low', count: severityTotals.low, color: '#06B6D4' },
    ];
    const radius = 54;
    const circumference = 2 * Math.PI * radius;
    let offset = 0;
    return items.map((item) => {
      const fraction = item.count / total;
      const length = fraction * circumference;
      const segment = {
        ...item,
        percentage: Math.round((item.count / total) * 100),
        dasharray: `${length} ${circumference - length}`,
        dashoffset: -offset,
      };
      offset += length;
      return segment;
    });
  }, [severityTotals, totalVulnerabilities]);

  return (
    <div className="space-y-6">
      <SimulationBanner />

      {/* Primary KPI Row */}
      <section aria-label="Security overview metrics" className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-5">
          <p className="text-xs font-medium text-slate-400">Total Scans</p>
          <p className="mt-2 font-mono text-3xl font-semibold text-slate-50 tabular-nums">
            {scans.length}
          </p>
          <p className="mt-2 text-xs text-slate-400">
            {completedScans.length} completed · {scans.length - completedScans.length} blocked
          </p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-5">
          <p className="text-xs font-medium text-slate-400">
            Vulnerabilities Detected
          </p>
          <p className="mt-2 font-mono text-3xl font-semibold text-cyan-300 tabular-nums">
            {totalVulnerabilities}
          </p>
          <p className="mt-2 text-xs text-slate-400">
            Simulated findings across authorized targets
          </p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-5">
          <p className="text-xs font-medium text-slate-400">
            Critical & High Risk
          </p>
          <p className="mt-2 font-mono text-3xl font-semibold text-rose-400 tabular-nums">
            {highAndCritical}
          </p>
          <p className="mt-2 text-xs text-slate-400">
            {severityTotals.critical} Critical · {severityTotals.high} High priority
          </p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-5">
          <p className="text-xs font-medium text-slate-400">
            Medium & Low Risk
          </p>
          <p className="mt-2 font-mono text-3xl font-semibold text-amber-300 tabular-nums">
            {mediumAndLow}
          </p>
          <p className="mt-2 text-xs text-slate-400">
            {severityTotals.medium} Medium · {severityTotals.low} Low hardening items
          </p>
        </div>
      </section>

      {/* Security Overview Charts */}
      <section aria-label="Security overview charts" className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Severity Distribution Donut + Breakdown */}
        <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-6 lg:col-span-5">
          <div className="flex items-center justify-between gap-4">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-50">
                Severity Distribution
              </h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Breakdown across all simulated findings
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('results')}
              className="inline-flex items-center gap-1 text-xs font-medium text-cyan-300 hover:text-cyan-200 whitespace-nowrap"
            >
              <span>Inspect All</span>
              <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>

          <div className="mt-6 flex flex-col items-center gap-6 sm:flex-row">
            <div className="relative h-36 w-36 shrink-0">
              <svg
                viewBox="0 0 140 140"
                className="h-full w-full -rotate-90"
                role="img"
                aria-label="Vulnerability severity distribution chart"
              >
                <circle
                  cx="70"
                  cy="70"
                  r="54"
                  fill="none"
                  stroke="#1E293B"
                  strokeWidth="14"
                />
                {totalVulnerabilities > 0 &&
                  donutSegments.map((seg) => (
                    <circle
                      key={seg.label}
                      cx="70"
                      cy="70"
                      r="54"
                      fill="none"
                      stroke={seg.color}
                      strokeWidth="14"
                      strokeDasharray={seg.dasharray}
                      strokeDashoffset={seg.dashoffset}
                      strokeLinecap="butt"
                    />
                  ))}
              </svg>
              <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
                <span className="font-mono text-2xl font-semibold text-slate-50 tabular-nums">
                  {totalVulnerabilities}
                </span>
                <span className="text-[11px] text-slate-400">Total</span>
              </div>
            </div>

            <div className="w-full flex-1 space-y-3">
              {donutSegments.map((seg) => (
                <div key={seg.label} className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="flex items-center gap-2 font-medium text-slate-200">
                      <span
                        className="inline-block h-2.5 w-2.5 rounded-xs"
                        style={{ backgroundColor: seg.color }}
                        aria-hidden="true"
                      />
                      {seg.label}
                    </span>
                    <span className="font-mono text-slate-300 tabular-nums">
                      {seg.count} ({totalVulnerabilities > 0 ? seg.percentage : 0}%)
                    </span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                    <div
                      className="h-full rounded-full transition-all duration-300"
                      style={{
                        width: `${totalVulnerabilities > 0 ? seg.percentage : 0}%`,
                        backgroundColor: seg.color,
                      }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Scan Risk & Finding Trend Bar Chart */}
        <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-6 lg:col-span-7">
          <div className="flex items-center justify-between gap-4">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-50">
                Scan Risk Posture Overview
              </h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Composite simulated risk score and finding volume per assessment
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('scanner')}
              className="inline-flex items-center gap-1 text-xs font-medium text-cyan-300 hover:text-cyan-200 whitespace-nowrap"
            >
              <Radar className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Run New Scan</span>
            </button>
          </div>

          {chartScans.length === 0 ? (
            <div className="flex h-48 items-center justify-center text-sm text-slate-400">
              Run a simulated scan to populate risk trend metrics.
            </div>
          ) : (
            <div className="mt-6 space-y-4">
              <div className="grid grid-cols-6 items-end gap-3 h-44 border-b border-slate-800 pb-3 pt-4">
                {chartScans.map((scan) => {
                  const totalForScan =
                    scan.summaryCounts.critical +
                    scan.summaryCounts.high +
                    scan.summaryCounts.medium +
                    scan.summaryCounts.low;
                  const barHeight = Math.max(14, scan.riskScore);
                  return (
                    <button
                      key={scan.id}
                      type="button"
                      onClick={() => onInspectScan(scan.id, 'results')}
                      className="group flex h-full flex-col items-center justify-end gap-2 focus-visible:outline-none"
                      title={`${scan.targetHostname} · Risk ${scan.riskScore}/100 · ${totalForScan} findings`}
                    >
                      <span className="font-mono text-[11px] text-slate-400 group-hover:text-cyan-300 tabular-nums">
                        {scan.riskScore}
                      </span>
                      <div className="flex w-full max-w-[42px] flex-1 items-end rounded-t-md bg-slate-900/70">
                        <div
                          className="w-full rounded-t-md bg-gradient-to-t from-blue-600 to-cyan-400 transition-opacity duration-150 group-hover:opacity-90"
                          style={{ height: `${barHeight}%` }}
                        />
                      </div>
                      <span className="w-full truncate text-center font-mono text-[10px] text-slate-400 group-hover:text-slate-200">
                        {scan.id.replace('SCAN-2026-', '#')}
                      </span>
                    </button>
                  );
                })}
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
                <span>Click any scan column to inspect its vulnerability findings</span>
                <span className="font-mono tabular-nums">
                  Scale: 0–100 Composite Risk Index (Simulated)
                </span>
              </div>
            </div>
          )}
        </div>
      </section>

      {/* Recent Scan History Table */}
      <section className="rounded-xl border border-slate-800 bg-[#0B1120] overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 px-6 py-4">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-50">
              Recent Scan History
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Latest authorized target assessments and enforcement checks
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('history')}
            className="text-xs font-medium text-cyan-300 hover:text-cyan-200"
          >
            View Full History
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-800/80 bg-[#070C18] text-xs font-medium text-slate-400">
              <tr>
                <th className="px-6 py-3">Scan ID</th>
                <th className="px-6 py-3">Target</th>
                <th className="px-6 py-3">Status</th>
                <th className="px-6 py-3">Findings Breakdown</th>
                <th className="px-6 py-3 text-right">Date</th>
                <th className="px-6 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {recentScans.map((scan) => (
                <tr
                  key={scan.id}
                  className="transition-colors hover:bg-slate-800/30"
                >
                  <td className="px-6 py-3.5 font-mono text-xs text-slate-300 whitespace-nowrap tabular-nums">
                    {scan.id}
                  </td>
                  <td className="px-6 py-3.5">
                    <p className="font-mono text-xs font-medium text-slate-100 truncate max-w-[260px]">
                      {scan.targetUrl}
                    </p>
                  </td>
                  <td className="px-6 py-3.5 whitespace-nowrap">
                    {scan.status === 'completed' ? (
                      <span className="text-xs font-medium text-emerald-400">
                        Completed (Simulated)
                      </span>
                    ) : (
                      <span className="text-xs font-medium text-rose-400">
                        Blocked · Unauthorized
                      </span>
                    )}
                  </td>
                  <td className="px-6 py-3.5 font-mono text-xs text-slate-300 whitespace-nowrap tabular-nums">
                    {scan.status === 'completed' ? (
                      <span>
                        <span className="text-rose-400">{scan.summaryCounts.critical}C</span>
                        {' · '}
                        <span className="text-orange-400">{scan.summaryCounts.high}H</span>
                        {' · '}
                        <span className="text-amber-300">{scan.summaryCounts.medium}M</span>
                        {' · '}
                        <span className="text-cyan-300">{scan.summaryCounts.low}L</span>
                      </span>
                    ) : (
                      <span className="text-slate-500">—</span>
                    )}
                  </td>
                  <td className="px-6 py-3.5 text-right font-mono text-xs text-slate-400 whitespace-nowrap tabular-nums">
                    {new Date(scan.startedAt).toLocaleDateString('en-US', {
                      month: 'short',
                      day: 'numeric',
                      year: 'numeric',
                    })}
                  </td>
                  <td className="px-6 py-3.5 text-right whitespace-nowrap">
                    {scan.status === 'completed' ? (
                      <div className="inline-flex items-center gap-3">
                        <button
                          type="button"
                          onClick={() => onInspectScan(scan.id, 'results')}
                          className="inline-flex items-center gap-1 text-xs font-medium text-cyan-300 hover:text-cyan-200"
                        >
                          <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>Results</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => onInspectScan(scan.id, 'reports')}
                          className="inline-flex items-center gap-1 text-xs font-medium text-slate-300 hover:text-white"
                        >
                          <FileText className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>Report</span>
                        </button>
                      </div>
                    ) : (
                      <span className="text-xs text-slate-500">Policy Rejected</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
