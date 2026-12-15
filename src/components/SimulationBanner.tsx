import { FlaskConical } from 'lucide-react';

interface SimulationBannerProps {
  context?: string;
}

export function SimulationBanner({
  context = 'All vulnerability data and scan runs displayed in this workspace are simulated locally for evaluation and demonstration. No live network exploits or unauthorized probes are executed.',
}: SimulationBannerProps) {
  return (
    <div
      role="status"
      className="flex items-start gap-3 rounded-xl border border-cyan-500/25 bg-[#0B1426] px-4 py-3 text-sm text-slate-300"
    >
      <FlaskConical
        className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400"
        aria-hidden="true"
      />
      <p className="leading-relaxed">
        <span className="font-semibold text-cyan-300">Simulated Environment: </span>
        {context}
      </p>
    </div>
  );
}
