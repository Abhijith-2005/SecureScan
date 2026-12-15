import { AlertOctagon, AlertTriangle, Info, ShieldAlert } from 'lucide-react';
import { SeverityLevel } from '../types/security';

interface SeverityBadgeProps {
  severity: SeverityLevel;
  compact?: boolean;
}

const SEVERITY_STYLES: Record<
  SeverityLevel,
  {
    container: string;
    icon: typeof AlertOctagon;
  }
> = {
  Critical: {
    container: 'bg-rose-500/10 text-rose-300 border-rose-500/30',
    icon: AlertOctagon,
  },
  High: {
    container: 'bg-orange-500/10 text-orange-300 border-orange-500/30',
    icon: ShieldAlert,
  },
  Medium: {
    container: 'bg-amber-500/10 text-amber-300 border-amber-500/30',
    icon: AlertTriangle,
  },
  Low: {
    container: 'bg-cyan-500/10 text-cyan-300 border-cyan-500/30',
    icon: Info,
  },
};

export function SeverityBadge({ severity, compact = false }: SeverityBadgeProps) {
  const { container, icon: Icon } = SEVERITY_STYLES[severity];

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border font-medium whitespace-nowrap shrink-0 ${container} ${
        compact ? 'px-2 py-0.5 text-xs' : 'px-2.5 py-1 text-xs'
      }`}
    >
      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      <span>{severity}</span>
    </span>
  );
}
