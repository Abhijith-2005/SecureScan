export type AppPage =
  | 'landing'
  | 'login'
  | 'register'
  | 'dashboard'
  | 'scanner'
  | 'results'
  | 'reports'
  | 'history';

export type SeverityLevel = 'Critical' | 'High' | 'Medium' | 'Low';

export type ScanProfile = 'headers' | 'baseline' | 'full_simulated';

export type ScanStatus = 'completed' | 'blocked';

export interface UserAccount {
  id: string;
  fullName: string;
  email: string;
  organization: string;
  role: string;
  createdAt: string;
}

export interface AuthorizedTarget {
  id: string;
  url: string;
  hostname: string;
  label: string;
  verificationMethod: 'preset_sandbox' | 'signed_attestation';
  authorizedBy: string;
  verifiedAt: string;
}

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface VulnerabilityFinding {
  id: string;
  scanId: string;
  title: string;
  severity: SeverityLevel;
  cweId: string;
  owaspCategory: string;
  affectedUrl: string;
  httpMethod: string;
  parameter: string;
  description: string;
  evidenceSnippet: string;
  remediation: string;
  remediationCode?: string;
  isSimulated: true;
}

export interface ScanRecord {
  id: string;
  targetUrl: string;
  targetHostname: string;
  profile: ScanProfile;
  status: ScanStatus;
  isSimulated: true;
  startedAt: string;
  completedAt: string;
  durationSeconds: number;
  summaryCounts: SeverityCounts;
  riskScore: number;
  totalRequestsSimulated: number;
  initiatedBy: string;
  authorizationConfirmed: boolean;
}

export interface RegisterPayload {
  fullName: string;
  email: string;
  organization: string;
  password: string;
}

export interface LoginPayload {
  email: string;
  password: string;
}

export interface TargetValidationResult {
  valid: boolean;
  authorized: boolean;
  normalizedUrl?: string;
  hostname?: string;
  matchedTarget?: AuthorizedTarget;
  reason?: string;
}

export interface StartScanPayload {
  targetUrl: string;
  profile: ScanProfile;
  authorizationConfirmed: boolean;
  initiatedBy: string;
}

/**
 * Typed REST-compatible service interface designed for seamless migration
 * from LocalSimulatedAdapter to a Python Flask + SQLite + OWASP ZAP backend.
 */
export interface SecurityApiAdapter {
  getSession(): Promise<UserAccount | null>;
  login(payload: LoginPayload): Promise<UserAccount>;
  loginDemo(): Promise<UserAccount>;
  register(payload: RegisterPayload): Promise<UserAccount>;
  logout(): Promise<void>;

  listAuthorizedTargets(): Promise<AuthorizedTarget[]>;
  authorizeCustomTarget(
    url: string,
    label: string,
    authorizedBy: string
  ): Promise<AuthorizedTarget>;
  validateTargetUrl(url: string): Promise<TargetValidationResult>;

  listScans(): Promise<ScanRecord[]>;
  getScanById(scanId: string): Promise<ScanRecord | null>;
  listFindingsByScan(scanId: string): Promise<VulnerabilityFinding[]>;
  listAllFindings(): Promise<VulnerabilityFinding[]>;

  executeSimulatedScan(
    payload: StartScanPayload,
    onProgress?: (stageIndex: number, progress: number, statusText: string) => void
  ): Promise<{ scan: ScanRecord; findings: VulnerabilityFinding[] }>;
  deleteScan(scanId: string): Promise<void>;
}
