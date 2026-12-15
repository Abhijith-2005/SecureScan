import {
  DEMO_ACCOUNT,
  INITIAL_AUTHORIZED_TARGETS,
  INITIAL_FINDINGS,
  INITIAL_SCANS,
} from '../data/demoData';
import {
  AuthorizedTarget,
  LoginPayload,
  RegisterPayload,
  ScanProfile,
  ScanRecord,
  SecurityApiAdapter,
  SeverityCounts,
  StartScanPayload,
  TargetValidationResult,
  UserAccount,
  VulnerabilityFinding,
} from '../types/security';
import { FlaskRestSecurityAdapter } from './flaskRestAdapter';

const STORAGE_KEYS = {
  USERS: 'securescan_users_v1',
  SESSION: 'securescan_session_v1',
  TARGETS: 'securescan_targets_v1',
  SCANS: 'securescan_scans_v1',
  FINDINGS: 'securescan_findings_v1',
};

interface StoredUser extends UserAccount {
  passwordHash: string;
}

const PRIVATE_OR_LOCAL_PATTERNS = [
  /^localhost$/i,
  /^127\.\d+\.\d+\.\d+$/,
  /^0\.0\.0\.0$/,
  /^::1$/,
  /^10\.\d+\.\d+\.\d+$/,
  /^192\.168\.\d+\.\d+$/,
  /^172\.(1[6-9]|2\d|3[0-1])\.\d+\.\d+$/,
  /^169\.254\.\d+\.\d+$/,
  /\.internal$/i,
  /\.onion$/i,
];

function simpleHash(input: string): string {
  let hash = 2166136261;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return `ss_${(hash >>> 0).toString(16)}`;
}

function readStorage<T>(key: string, fallback: T): T {
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) return fallback;
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function writeStorage<T>(key: string, value: T): void {
  try {
    window.localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // Ignore quota errors in restricted sandboxes
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function computeRiskScore(counts: SeverityCounts): number {
  const weighted =
    counts.critical * 28 +
    counts.high * 15 +
    counts.medium * 7 +
    counts.low * 2;
  return Math.min(98, Math.max(12, weighted));
}

function generateDeterministicFindings(
  scanId: string,
  normalizedUrl: string,
  hostname: string,
  profile: ScanProfile
): VulnerabilityFinding[] {
  const baseUrl = normalizedUrl.replace(/\/+$/, '');
  const seedNum = hostname
    .split('')
    .reduce((acc, ch) => acc + ch.charCodeAt(0), 0);

  const catalog: Omit<VulnerabilityFinding, 'id' | 'scanId'>[] = [
    {
      title: 'Missing Content-Security-Policy (CSP) Enforcement',
      severity: 'Medium',
      cweId: 'CWE-693',
      owaspCategory: 'A05:2021 Security Misconfiguration',
      affectedUrl: `${baseUrl}/`,
      httpMethod: 'GET',
      parameter: 'Response Header',
      description:
        'Simulated passive header check did not detect a Content-Security-Policy directive restricting script and frame origins.',
      evidenceSnippet: `Simulated check against ${hostname}: Content-Security-Policy header absent`,
      remediation:
        "Define a strict Content-Security-Policy header limiting script-src to 'self' and blocking object embeds.",
      remediationCode:
        "Content-Security-Policy: default-src 'self'; script-src 'self'; frame-ancestors 'none';",
      isSimulated: true,
    },
    {
      title: 'HSTS Header Missing or Short Max-Age',
      severity: 'Low',
      cweId: 'CWE-319',
      owaspCategory: 'A02:2021 Cryptographic Failures',
      affectedUrl: `${baseUrl}/`,
      httpMethod: 'GET',
      parameter: 'Strict-Transport-Security',
      description:
        'Simulated TLS transport inspection recommends enforcing Strict-Transport-Security with at least a 12-month max-age.',
      evidenceSnippet: `Simulated check against ${hostname}: HSTS max-age below 31536000`,
      remediation:
        'Enable Strict-Transport-Security: max-age=31536000; includeSubDomains at your TLS ingress.',
      isSimulated: true,
    },
    {
      title: 'Session Cookie Missing SameSite Attribute',
      severity: 'Medium',
      cweId: 'CWE-1275',
      owaspCategory: 'A07:2021 Identification and Authentication Failures',
      affectedUrl: `${baseUrl}/login`,
      httpMethod: 'POST',
      parameter: 'Set-Cookie',
      description:
        'Simulated session inspection identified cookies issued without an explicit SameSite=Lax or SameSite=Strict policy.',
      evidenceSnippet: 'Set-Cookie: session_id=...; Path=/; HttpOnly; Secure',
      remediation:
        'Configure SameSite=Lax (or Strict for high-sensitivity portals) on every session cookie.',
      isSimulated: true,
    },
    {
      title: 'Reflected Input Echo in Search Query Handler',
      severity: 'High',
      cweId: 'CWE-79',
      owaspCategory: 'A03:2021 Injection',
      affectedUrl: `${baseUrl}/search`,
      httpMethod: 'GET',
      parameter: 'q',
      description:
        'Simulated baseline XSS probe indicates query parameter input should be strictly HTML-encoded prior to template rendering.',
      evidenceSnippet: `Simulated probe on ${baseUrl}/search?q=securescan_probe -> reflected in response model`,
      remediation:
        'Use auto-escaping template bindings and avoid inserting query parameters via raw innerHTML.',
      isSimulated: true,
    },
    {
      title: 'Unauthenticated API Pagination Metadata Exposure',
      severity: 'Low',
      cweId: 'CWE-200',
      owaspCategory: 'A01:2021 Broken Access Control',
      affectedUrl: `${baseUrl}/api/v1/items`,
      httpMethod: 'GET',
      parameter: 'limit',
      description:
        'Simulated endpoint enumeration indicates unbounded page size limits could allow excessive record extraction in one request.',
      evidenceSnippet: `GET ${baseUrl}/api/v1/items?limit=10000 (simulated boundary test)`,
      remediation:
        'Cap pagination page size server-side (e.g., max 100 items per request) and require authentication.',
      isSimulated: true,
    },
    {
      title: 'SQL Injection Risk in Legacy Report Filter',
      severity: 'Critical',
      cweId: 'CWE-89',
      owaspCategory: 'A03:2021 Injection',
      affectedUrl: `${baseUrl}/api/v1/reports/filter`,
      httpMethod: 'POST',
      parameter: 'sortBy',
      description:
        'Simulated active rule profile flagged dynamic ORDER BY column interpolation without an explicit field allowlist.',
      evidenceSnippet: `Simulated SQLi probe on parameter "sortBy" at ${baseUrl}/api/v1/reports/filter`,
      remediation:
        'Validate sortBy against an enum/map of approved column names before constructing SQL statements.',
      remediationCode:
        'const ALLOWED_SORTS = new Set(["created_at", "severity", "status"]);',
      isSimulated: true,
    },
    {
      title: 'Permissive CORS Origin Reflection on User Endpoint',
      severity: 'High',
      cweId: 'CWE-942',
      owaspCategory: 'A05:2021 Security Misconfiguration',
      affectedUrl: `${baseUrl}/api/v1/user/profile`,
      httpMethod: 'OPTIONS',
      parameter: 'Origin',
      description:
        'Simulated preflight check flagged overly broad Access-Control-Allow-Origin configuration across authenticated API endpoints.',
      evidenceSnippet: `OPTIONS ${baseUrl}/api/v1/user/profile -> simulated wildcard/origin reflection warning`,
      remediation:
        'Configure an explicit origin allowlist matching only known frontend application hostnames.',
      isSimulated: true,
    },
  ];

  let selected: Omit<VulnerabilityFinding, 'id' | 'scanId'>[] = [];
  if (profile === 'headers') {
    selected = catalog.slice(0, 3);
  } else if (profile === 'baseline') {
    selected = [catalog[0], catalog[1], catalog[2], catalog[3], catalog[4]];
  } else {
    // Full simulated scan includes critical/high depending on deterministic host seed
    selected = seedNum % 2 === 0 ? catalog.slice(0, 6) : [catalog[5], catalog[6], catalog[3], catalog[0], catalog[2], catalog[1]];
  }

  return selected.map((item, idx) => ({
    ...item,
    id: `VULN-${scanId.slice(-3)}-${idx + 1}`,
    scanId,
  }));
}

/**
 * LocalSimulatedSecurityAdapter
 * Mirrors future Python Flask + SQLite + OWASP ZAP API contract.
 */
class LocalSimulatedSecurityAdapter implements SecurityApiAdapter {
  private ensureSeeded(): void {
    const users = readStorage<StoredUser[]>(STORAGE_KEYS.USERS, []);
    if (users.length === 0) {
      const demoStored: StoredUser = {
        ...DEMO_ACCOUNT,
        passwordHash: simpleHash('SecureDemo!2026'),
      };
      writeStorage(STORAGE_KEYS.USERS, [demoStored]);
    }

    const targets = readStorage<AuthorizedTarget[]>(STORAGE_KEYS.TARGETS, []);
    if (targets.length === 0) {
      writeStorage(STORAGE_KEYS.TARGETS, INITIAL_AUTHORIZED_TARGETS);
    }

    const scans = readStorage<ScanRecord[]>(STORAGE_KEYS.SCANS, []);
    if (scans.length === 0) {
      writeStorage(STORAGE_KEYS.SCANS, INITIAL_SCANS);
    }

    const findings = readStorage<VulnerabilityFinding[]>(
      STORAGE_KEYS.FINDINGS,
      []
    );
    if (findings.length === 0) {
      writeStorage(STORAGE_KEYS.FINDINGS, INITIAL_FINDINGS);
    }
  }

  async getSession(): Promise<UserAccount | null> {
    this.ensureSeeded();
    return readStorage<UserAccount | null>(STORAGE_KEYS.SESSION, null);
  }

  async login(payload: LoginPayload): Promise<UserAccount> {
    this.ensureSeeded();
    await sleep(250);
    const email = payload.email.trim().toLowerCase();
    const users = readStorage<StoredUser[]>(STORAGE_KEYS.USERS, []);
    const matched = users.find((u) => u.email.toLowerCase() === email);
    if (!matched || matched.passwordHash !== simpleHash(payload.password)) {
      throw new Error('Invalid email or password. Use your registered account or try the Demo Analyst login.');
    }
    const { passwordHash: _, ...account } = matched;
    writeStorage(STORAGE_KEYS.SESSION, account);
    return account;
  }

  async loginDemo(): Promise<UserAccount> {
    this.ensureSeeded();
    await sleep(200);
    writeStorage(STORAGE_KEYS.SESSION, DEMO_ACCOUNT);
    return DEMO_ACCOUNT;
  }

  async register(payload: RegisterPayload): Promise<UserAccount> {
    this.ensureSeeded();
    await sleep(250);
    const email = payload.email.trim().toLowerCase();
    const users = readStorage<StoredUser[]>(STORAGE_KEYS.USERS, []);
    if (users.some((u) => u.email.toLowerCase() === email)) {
      throw new Error('An account with this email address already exists.');
    }

    const newUser: StoredUser = {
      id: `usr_${Date.now()}`,
      fullName: payload.fullName.trim(),
      email,
      organization: payload.organization.trim() || 'Independent Security Team',
      role: 'Security Analyst',
      createdAt: new Date().toISOString(),
      passwordHash: simpleHash(payload.password),
    };

    writeStorage(STORAGE_KEYS.USERS, [...users, newUser]);
    const { passwordHash: _, ...account } = newUser;
    writeStorage(STORAGE_KEYS.SESSION, account);
    return account;
  }

  async logout(): Promise<void> {
    window.localStorage.removeItem(STORAGE_KEYS.SESSION);
  }

  async listAuthorizedTargets(): Promise<AuthorizedTarget[]> {
    this.ensureSeeded();
    return readStorage<AuthorizedTarget[]>(
      STORAGE_KEYS.TARGETS,
      INITIAL_AUTHORIZED_TARGETS
    );
  }

  async validateTargetUrl(rawUrl: string): Promise<TargetValidationResult> {
    this.ensureSeeded();
    const trimmed = rawUrl.trim();
    if (!trimmed) {
      return { valid: false, authorized: false, reason: 'Enter a target URL to validate.' };
    }

    const withProtocol = /^https?:\/\//i.test(trimmed)
      ? trimmed
      : `https://${trimmed}`;

    let parsed: URL;
    try {
      parsed = new URL(withProtocol);
    } catch {
      return {
        valid: false,
        authorized: false,
        reason: 'Invalid URL format. Include a valid domain such as https://staging.example.com.',
      };
    }

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return {
        valid: false,
        authorized: false,
        reason: 'Only http:// and https:// web targets are supported.',
      };
    }

    const hostname = parsed.hostname.toLowerCase();
    if (!hostname.includes('.')) {
      return {
        valid: false,
        authorized: false,
        reason: 'Enter a fully qualified domain name.',
      };
    }

    if (PRIVATE_OR_LOCAL_PATTERNS.some((pattern) => pattern.test(hostname))) {
      return {
        valid: false,
        authorized: false,
        reason:
          'Localhost, loopback, and private RFC1918 network addresses are strictly blocked by security policy.',
      };
    }

    const normalizedUrl = `${parsed.protocol}//${parsed.host}${parsed.pathname === '/' ? '' : parsed.pathname}`;
    const targets = await this.listAuthorizedTargets();
    const matchedTarget = targets.find(
      (t) => t.hostname.toLowerCase() === hostname
    );

    if (!matchedTarget) {
      return {
        valid: true,
        authorized: false,
        normalizedUrl,
        hostname,
        reason:
          'Domain is not on your verified allowlist. Authorize this domain with written ownership attestation before scanning.',
      };
    }

    return {
      valid: true,
      authorized: true,
      normalizedUrl,
      hostname,
      matchedTarget,
    };
  }

  async authorizeCustomTarget(
    rawUrl: string,
    label: string,
    authorizedBy: string
  ): Promise<AuthorizedTarget> {
    const check = await this.validateTargetUrl(rawUrl);
    if (!check.valid || !check.normalizedUrl || !check.hostname) {
      throw new Error(check.reason || 'Target URL is not eligible for authorization.');
    }

    const targets = await this.listAuthorizedTargets();
    const existing = targets.find(
      (t) => t.hostname.toLowerCase() === check.hostname
    );
    if (existing) {
      return existing;
    }

    const created: AuthorizedTarget = {
      id: `tgt_${Date.now()}`,
      url: check.normalizedUrl,
      hostname: check.hostname,
      label: label.trim() || check.hostname,
      verificationMethod: 'signed_attestation',
      authorizedBy,
      verifiedAt: new Date().toISOString(),
    };

    writeStorage(STORAGE_KEYS.TARGETS, [created, ...targets]);
    return created;
  }

  async listScans(): Promise<ScanRecord[]> {
    this.ensureSeeded();
    const scans = readStorage<ScanRecord[]>(STORAGE_KEYS.SCANS, INITIAL_SCANS);
    return [...scans].sort(
      (a, b) => new Date(b.startedAt).getTime() - new Date(a.startedAt).getTime()
    );
  }

  async getScanById(scanId: string): Promise<ScanRecord | null> {
    const scans = await this.listScans();
    return scans.find((s) => s.id === scanId) ?? null;
  }

  async listFindingsByScan(scanId: string): Promise<VulnerabilityFinding[]> {
    this.ensureSeeded();
    const findings = readStorage<VulnerabilityFinding[]>(
      STORAGE_KEYS.FINDINGS,
      INITIAL_FINDINGS
    );
    return findings.filter((f) => f.scanId === scanId);
  }

  async listAllFindings(): Promise<VulnerabilityFinding[]> {
    this.ensureSeeded();
    return readStorage<VulnerabilityFinding[]>(
      STORAGE_KEYS.FINDINGS,
      INITIAL_FINDINGS
    );
  }

  async executeSimulatedScan(
    payload: StartScanPayload,
    onProgress?: (stageIndex: number, progress: number, statusText: string) => void
  ): Promise<{ scan: ScanRecord; findings: VulnerabilityFinding[] }> {
    const validation = await this.validateTargetUrl(payload.targetUrl);

    if (!validation.valid) {
      throw new Error(validation.reason || 'Invalid target URL.');
    }

    if (!validation.authorized || !payload.authorizationConfirmed) {
      throw new Error(
        'Target is not authorized or testing authorization attestation is unchecked. Unauthorized scanning is prohibited.'
      );
    }

    const stages = [
      { idx: 0, pct: 18, label: 'Verifying target allowlist & scope boundaries (Simulated)' },
      { idx: 1, pct: 44, label: 'Inspecting simulated HTTP response & TLS headers' },
      { idx: 2, pct: 76, label: 'Evaluating simulated OWASP Top 10 rule patterns' },
      { idx: 3, pct: 100, label: 'Compiling simulated findings & risk summary' },
    ];

    for (const stage of stages) {
      onProgress?.(stage.idx, stage.pct, stage.label);
      await sleep(550);
    }

    const existingScans = await this.listScans();
    const nextNumber = 105 + existingScans.length;
    const scanId = `SCAN-2026-${nextNumber}`;
    const now = new Date();
    const durationSeconds =
      payload.profile === 'headers'
        ? 42
        : payload.profile === 'baseline'
          ? 88
          : 134;
    const startedAt = new Date(now.getTime() - durationSeconds * 1000);

    const generatedFindings = generateDeterministicFindings(
      scanId,
      validation.normalizedUrl!,
      validation.hostname!,
      payload.profile
    );

    const summaryCounts: SeverityCounts = {
      critical: generatedFindings.filter((f) => f.severity === 'Critical').length,
      high: generatedFindings.filter((f) => f.severity === 'High').length,
      medium: generatedFindings.filter((f) => f.severity === 'Medium').length,
      low: generatedFindings.filter((f) => f.severity === 'Low').length,
    };

    const newScan: ScanRecord = {
      id: scanId,
      targetUrl: validation.normalizedUrl!,
      targetHostname: validation.hostname!,
      profile: payload.profile,
      status: 'completed',
      isSimulated: true,
      startedAt: startedAt.toISOString(),
      completedAt: now.toISOString(),
      durationSeconds,
      summaryCounts,
      riskScore: computeRiskScore(summaryCounts),
      totalRequestsSimulated:
        payload.profile === 'headers'
          ? 280
          : payload.profile === 'baseline'
            ? 840
            : 1490,
      initiatedBy: payload.initiatedBy,
      authorizationConfirmed: true,
    };

    const existingFindings = await this.listAllFindings();
    writeStorage(STORAGE_KEYS.SCANS, [newScan, ...existingScans]);
    writeStorage(STORAGE_KEYS.FINDINGS, [
      ...generatedFindings,
      ...existingFindings,
    ]);

    return { scan: newScan, findings: generatedFindings };
  }

  async deleteScan(scanId: string): Promise<void> {
    const scans = await this.listScans();
    const findings = await this.listAllFindings();
    writeStorage(
      STORAGE_KEYS.SCANS,
      scans.filter((s) => s.id !== scanId)
    );
    writeStorage(
      STORAGE_KEYS.FINDINGS,
      findings.filter((f) => f.scanId !== scanId)
    );
  }
}

const useFlaskBackend = import.meta.env.VITE_API_MODE === 'flask';
const flaskBaseUrl =
  import.meta.env.VITE_FLASK_API_URL || 'http://localhost:5000';

export const securityApi: SecurityApiAdapter = useFlaskBackend
  ? new FlaskRestSecurityAdapter(flaskBaseUrl)
  : new LocalSimulatedSecurityAdapter();
