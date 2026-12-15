import { ReactNode, useState } from 'react';
import {
  FileText,
  History,
  LayoutDashboard,
  LogOut,
  Menu,
  Radar,
  ShieldAlert,
  X,
} from 'lucide-react';
import { AppPage, UserAccount } from '../types/security';
import { BrandMark } from './BrandMark';

interface WorkspaceLayoutProps {
  activePage: Exclude<AppPage, 'landing' | 'login' | 'register'>;
  onNavigate: (page: AppPage) => void;
  user: UserAccount;
  onLogout: () => void;
  children: ReactNode;
}

const NAV_ITEMS: {
  id: Exclude<AppPage, 'landing' | 'login' | 'register'>;
  label: string;
  icon: typeof LayoutDashboard;
}[] = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'scanner', label: 'Website Scanner', icon: Radar },
  { id: 'results', label: 'Vulnerability Results', icon: ShieldAlert },
  { id: 'reports', label: 'Reports', icon: FileText },
  { id: 'history', label: 'Scan History', icon: History },
];

const PAGE_TITLES: Record<
  Exclude<AppPage, 'landing' | 'login' | 'register'>,
  string
> = {
  dashboard: 'Security Overview Dashboard',
  scanner: 'Authorized Website Scanner',
  results: 'Vulnerability Results',
  reports: 'Assessment Reports',
  history: 'Scan History',
};

export function WorkspaceLayout({
  activePage,
  onNavigate,
  user,
  onLogout,
  children,
}: WorkspaceLayoutProps) {
  const [sidebarOpen, setSidebarOpen] = useState(false);

  const handleSelectNav = (page: AppPage) => {
    setSidebarOpen(false);
    onNavigate(page);
  };

  const sidebarContent = (
    <div className="flex h-full flex-col justify-between bg-[#070C18] border-r border-slate-800/80">
      <div>
        <div className="flex items-center justify-between border-b border-slate-800/80 px-5 py-4">
          <BrandMark onClick={() => handleSelectNav('landing')} />
          <button
            type="button"
            onClick={() => setSidebarOpen(false)}
            aria-label="Close sidebar"
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100 lg:hidden"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav aria-label="Workspace navigation" className="px-3 py-5 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activePage === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleSelectNav(item.id)}
                aria-current={isActive ? 'page' : undefined}
                className={`flex w-full items-center gap-3 rounded-lg px-3.5 py-2.5 text-sm font-medium transition-colors whitespace-nowrap ${
                  isActive
                    ? 'bg-blue-600/15 text-cyan-300 border border-blue-500/30'
                    : 'text-slate-300 border border-transparent hover:bg-slate-800/60 hover:text-slate-100'
                }`}
              >
                <Icon
                  className={`h-4 w-4 shrink-0 ${
                    isActive ? 'text-cyan-400' : 'text-slate-400'
                  }`}
                  aria-hidden="true"
                />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>
      </div>

      <div className="border-t border-slate-800/80 p-4 space-y-3">
        <div className="px-1">
          <p className="truncate text-sm font-semibold text-slate-100">
            {user.fullName}
          </p>
          <p className="truncate text-xs text-slate-400">
            {user.role} · {user.organization}
          </p>
        </div>
        <button
          type="button"
          onClick={onLogout}
          className="flex w-full items-center justify-center gap-2 rounded-lg border border-slate-800 bg-[#0B1120] px-3 py-2 text-xs font-medium text-slate-300 transition-colors hover:border-slate-700 hover:text-white"
        >
          <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Sign Out</span>
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-[#050811] text-slate-200 flex">
      {/* Desktop Fixed Sidebar */}
      <aside className="hidden lg:block lg:w-64 lg:shrink-0">
        <div className="sticky top-0 h-screen">{sidebarContent}</div>
      </aside>

      {/* Mobile Drawer */}
      {sidebarOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-black/70 backdrop-blur-xs"
            onClick={() => setSidebarOpen(false)}
            aria-hidden="true"
          />
          <aside className="relative z-10 w-64 max-w-[80vw] h-full">
            {sidebarContent}
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex flex-1 flex-col min-w-0">
        <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-[#050811]/95 backdrop-blur-md">
          <div className="mx-auto flex max-w-7xl items-center justify-between gap-4 px-5 py-3.5 lg:px-8">
            <div className="flex items-center gap-3 min-w-0">
              <button
                type="button"
                onClick={() => setSidebarOpen(true)}
                aria-label="Open navigation sidebar"
                className="inline-flex h-10 w-10 items-center justify-center rounded-lg border border-slate-800 bg-[#0B1120] text-slate-200 lg:hidden shrink-0"
              >
                <Menu className="h-5 w-5" />
              </button>
              <div className="min-w-0">
                <p className="text-xs text-slate-400 truncate">
                  SecureScan Workspace <span aria-hidden="true">/</span>{' '}
                  <span className="text-cyan-300">Simulated Mode</span>
                </p>
                <h1 className="font-display text-lg font-semibold text-slate-50 truncate">
                  {PAGE_TITLES[activePage]}
                </h1>
              </div>
            </div>

            {activePage !== 'scanner' && (
              <button
                type="button"
                onClick={() => onNavigate('scanner')}
                className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-blue-500 whitespace-nowrap shrink-0"
              >
                <Radar className="h-3.5 w-3.5" aria-hidden="true" />
                <span>New Simulated Scan</span>
              </button>
            )}
          </div>
        </header>

        <main className="flex-1">
          <div className="mx-auto max-w-7xl px-5 py-6 lg:px-8 lg:py-8">
            {children}
          </div>
        </main>
      </div>
    </div>
  );
}
