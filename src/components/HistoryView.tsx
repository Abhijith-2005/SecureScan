import { useMemo, useState } from 'react';
import {
  FileText,
  RotateCw,
  Search,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import { ScanRecord } from '../types/security';
import { SimulationBanner } from './SimulationBanner';

interface HistoryViewProps {
  scans: ScanRecord[];
  onInspectScan: (scanId: string, targetPage: 'results' | 'reports') => void;
  onRerunScan: (targetUrl: string) => void;
  onDeleteScan: (scanId: string) => Promise<void>;
}

function formatProfile(profile: ScanRecord['profile']): string {
  switch (profile) {
    case 'headers':
      return 'Header Audit';
    case 'baseline':
      return 'Baseline';
    case 'full_simulated':
      return 'Full Simulation';
  }
}

export function HistoryView({
  scans,
  onInspectScan,
  onRerunScan,
  onDeleteScan,
}: HistoryViewProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | 'completed' | 'blocked'>('all');
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const filteredScans = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return scans.filter((s) => {
      const matchesStatus =
        statusFilter === 'all' || s.status === statusFilter;
      const matchesSearch =
        !q ||
        s.id.toLowerCase().includes(q) ||
        s.targetUrl.toLowerCase().includes(q) ||
        s.targetHostname.toLowerCase().includes(q);
      return matchesStatus && matchesSearch;
    });
  }, [scans, searchQuery, statusFilter]);

  const handleDelete = async (scanId: string) => {
    setDeletingId(scanId);
    try {
      await onDeleteScan(scanId);
    } finally {
      setDeletingId(null);
      setConfirmDeleteId(null);
    }
  };

  return (
    <div className="space-y-6">
      <SimulationBanner context="Historical records track both completed simulated scans and blocked unauthorized target attempts." />

      {/* Filter Toolbar */}
      <div className="flex flex-col gap-3 rounded-xl border border-slate-800 bg-[#0B1120] p-4 sm:flex-row sm:items-center sm:justify-between">
        <div
          role="tablist"
          aria-label="Filter scan history by status"
          className="flex items-center gap-1 rounded-lg border border-slate-800 bg-[#050811] p-1 self-start"
        >
          {(['all', 'completed', 'blocked'] as const).map((status) => (
            <button
              key={status}
              type="button"
              role="tab"
              aria-selected={statusFilter === status}
              onClick={() => setStatusFilter(status)}
              className={`rounded-md px-3 py-1.5 text-xs font-medium capitalize transition-colors ${
                statusFilter === status
                  ? 'bg-blue-600 text-white'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {status}
            </button>
          ))}
        </div>

        <div className="relative w-full sm:w-80">
          <Search
            className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500"
            aria-hidden="true"
          />
          <input
            type="search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search by target URL or Scan ID..."
            className="w-full rounded-lg border border-slate-700/80 bg-[#050811] py-2 pl-9 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
          />
        </div>
      </div>

      {/* History Table */}
      <div className="rounded-xl border border-slate-800 bg-[#0B1120] overflow-hidden">
        {filteredScans.length === 0 ? (
          <div className="p-10 text-center">
            <p className="text-sm font-medium text-slate-200">
              No scan history records match your current filter.
            </p>
            <button
              type="button"
              onClick={() => {
                setSearchQuery('');
                setStatusFilter('all');
              }}
              className="mt-3 text-xs font-medium text-cyan-300 hover:text-cyan-200"
            >
              Clear Filters
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-800 bg-[#070C18] text-xs font-medium text-slate-400">
                <tr>
                  <th className="px-5 py-3">Scan ID</th>
                  <th className="px-5 py-3">Target URL</th>
                  <th className="px-5 py-3">Profile</th>
                  <th className="px-5 py-3">Date & Time</th>
                  <th className="px-5 py-3">Status</th>
                  <th className="px-5 py-3">Risk</th>
                  <th className="px-5 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {filteredScans.map((scan) => (
                  <tr
                    key={scan.id}
                    className="transition-colors hover:bg-slate-800/30"
                  >
                    <td className="px-5 py-3.5 font-mono text-xs text-slate-300 whitespace-nowrap tabular-nums">
                      {scan.id}
                    </td>
                    <td className="px-5 py-3.5">
                      <p className="font-mono text-xs text-slate-100 truncate max-w-[260px]">
                        {scan.targetUrl}
                      </p>
                    </td>
                    <td className="px-5 py-3.5 text-xs text-slate-300 whitespace-nowrap">
                      {formatProfile(scan.profile)}
                    </td>
                    <td className="px-5 py-3.5 font-mono text-xs text-slate-400 whitespace-nowrap tabular-nums">
                      {new Date(scan.startedAt).toLocaleString('en-US', {
                        month: 'short',
                        day: '2-digit',
                        year: 'numeric',
                        hour: '2-digit',
                        minute: '2-digit',
                      })}
                    </td>
                    <td className="px-5 py-3.5 whitespace-nowrap">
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
                    <td className="px-5 py-3.5 font-mono text-xs text-slate-200 whitespace-nowrap tabular-nums">
                      {scan.status === 'completed'
                        ? `${scan.riskScore}/100`
                        : '—'}
                    </td>
                    <td className="px-5 py-3.5 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-3">
                        {scan.status === 'completed' && (
                          <>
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
                            <button
                              type="button"
                              onClick={() => onRerunScan(scan.targetUrl)}
                              className="inline-flex items-center gap-1 text-xs font-medium text-slate-300 hover:text-cyan-300"
                            >
                              <RotateCw className="h-3.5 w-3.5" aria-hidden="true" />
                              <span>Re-scan</span>
                            </button>
                          </>
                        )}

                        {confirmDeleteId === scan.id ? (
                          <span className="inline-flex items-center gap-2">
                            <button
                              type="button"
                              disabled={deletingId === scan.id}
                              onClick={() => handleDelete(scan.id)}
                              className="text-xs font-semibold text-rose-400 hover:text-rose-300"
                            >
                              {deletingId === scan.id ? 'Deleting...' : 'Confirm'}
                            </button>
                            <button
                              type="button"
                              onClick={() => setConfirmDeleteId(null)}
                              className="text-xs text-slate-400 hover:text-slate-200"
                            >
                              Cancel
                            </button>
                          </span>
                        ) : (
                          <button
                            type="button"
                            onClick={() => setConfirmDeleteId(scan.id)}
                            aria-label={`Delete scan ${scan.id}`}
                            className="inline-flex items-center text-slate-400 hover:text-rose-400"
                          >
                            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
