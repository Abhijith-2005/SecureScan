import { useCallback, useEffect, useState } from 'react';
import { AuthPages } from './components/AuthPages';
import { DashboardView } from './components/DashboardView';
import { HistoryView } from './components/HistoryView';
import { LandingPage } from './components/LandingPage';
import { ReportsView } from './components/ReportsView';
import { ResultsView } from './components/ResultsView';
import { ScannerView } from './components/ScannerView';
import { WorkspaceLayout } from './components/WorkspaceLayout';
import { securityApi } from './services/securityApi';
import {
  AppPage,
  ScanRecord,
  UserAccount,
  VulnerabilityFinding,
} from './types/security';

export default function App() {
  const [page, setPage] = useState<AppPage>('landing');
  const [user, setUser] = useState<UserAccount | null>(null);
  const [initializing, setInitializing] = useState(true);
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [findings, setFindings] = useState<VulnerabilityFinding[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string>('');
  const [scannerPrefillUrl, setScannerPrefillUrl] = useState<string | undefined>(
    undefined
  );

  const loadWorkspaceData = useCallback(async () => {
    const [scanList, findingList] = await Promise.all([
      securityApi.listScans(),
      securityApi.listAllFindings(),
    ]);
    setScans(scanList);
    setFindings(findingList);
    const firstCompleted = scanList.find((s) => s.status === 'completed');
    if (firstCompleted) {
      setSelectedScanId((prev) => prev || firstCompleted.id);
    }
  }, []);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const sessionUser = await securityApi.getSession();
        if (active) {
          setUser(sessionUser);
          await loadWorkspaceData();
        }
      } finally {
        if (active) setInitializing(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [loadWorkspaceData]);

  const handleNavigate = (target: AppPage) => {
    if (
      !user &&
      target !== 'landing' &&
      target !== 'login' &&
      target !== 'register'
    ) {
      setPage('login');
      return;
    }
    setPage(target);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleAuthSuccess = async (authenticatedUser: UserAccount) => {
    setUser(authenticatedUser);
    await loadWorkspaceData();
    setPage('dashboard');
  };

  const handleLogout = async () => {
    await securityApi.logout();
    setUser(null);
    setPage('landing');
  };

  const handleScanComplete = async (newScan: ScanRecord) => {
    await loadWorkspaceData();
    setSelectedScanId(newScan.id);
  };

  const handleInspectScan = (
    scanId: string,
    targetPage: 'results' | 'reports'
  ) => {
    setSelectedScanId(scanId);
    setPage(targetPage);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleRerunScan = (targetUrl: string) => {
    setScannerPrefillUrl(targetUrl);
    setPage('scanner');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleDeleteScan = async (scanId: string) => {
    await securityApi.deleteScan(scanId);
    await loadWorkspaceData();
  };

  if (initializing) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#050811] text-sm text-slate-400">
        Loading SecureScan...
      </div>
    );
  }

  if (page === 'landing') {
    return (
      <LandingPage
        onNavigate={handleNavigate}
        isAuthenticated={user !== null}
      />
    );
  }

  if (page === 'login' || page === 'register') {
    return (
      <AuthPages
        mode={page}
        onSwitchMode={(nextMode) => setPage(nextMode)}
        onNavigate={handleNavigate}
        onAuthSuccess={handleAuthSuccess}
      />
    );
  }

  if (!user) {
    return (
      <AuthPages
        mode="login"
        onSwitchMode={(nextMode) => setPage(nextMode)}
        onNavigate={handleNavigate}
        onAuthSuccess={handleAuthSuccess}
      />
    );
  }

  return (
    <WorkspaceLayout
      activePage={page}
      onNavigate={handleNavigate}
      user={user}
      onLogout={handleLogout}
    >
      {page === 'dashboard' && (
        <DashboardView
          scans={scans}
          findings={findings}
          onNavigate={handleNavigate}
          onInspectScan={handleInspectScan}
        />
      )}

      {page === 'scanner' && (
        <ScannerView
          user={user}
          initialTargetUrl={scannerPrefillUrl}
          onScanComplete={handleScanComplete}
          onInspectScan={handleInspectScan}
        />
      )}

      {page === 'results' && (
        <ResultsView
          scans={scans}
          findings={findings}
          selectedScanId={selectedScanId}
          onSelectScan={setSelectedScanId}
          onOpenReport={(scanId) => handleInspectScan(scanId, 'reports')}
        />
      )}

      {page === 'reports' && (
        <ReportsView
          scans={scans}
          findings={findings}
          selectedScanId={selectedScanId}
          onSelectScan={setSelectedScanId}
          onOpenResults={(scanId) => handleInspectScan(scanId, 'results')}
        />
      )}

      {page === 'history' && (
        <HistoryView
          scans={scans}
          onInspectScan={handleInspectScan}
          onRerunScan={handleRerunScan}
          onDeleteScan={handleDeleteScan}
        />
      )}
    </WorkspaceLayout>
  );
}
