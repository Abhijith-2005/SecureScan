import { ShieldCheck } from 'lucide-react';

interface BrandMarkProps {
  onClick?: () => void;
}

export function BrandMark({ onClick }: BrandMarkProps) {
  const content = (
    <span className="inline-flex items-center gap-2.5 whitespace-nowrap shrink-0">
      <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-blue-600/15 border border-cyan-400/30 text-cyan-400">
        <ShieldCheck className="h-4.5 w-4.5" aria-hidden="true" />
      </span>
      <span className="font-display text-lg font-bold tracking-tight text-slate-50">
        SecureScan
      </span>
    </span>
  );

  if (onClick) {
    return (
      <button
        type="button"
        onClick={onClick}
        className="text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 rounded-lg"
      >
        {content}
      </button>
    );
  }

  return content;
}
