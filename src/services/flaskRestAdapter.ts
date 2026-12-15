import {
  AuthorizedTarget,
  LoginPayload,
  RegisterPayload,
  ScanRecord,
  SecurityApiAdapter,
  StartScanPayload,
  TargetValidationResult,
  UserAccount,
  VulnerabilityFinding,
} from '../types/security';

const TOKEN_STORAGE_KEY = 'securescan_flask_token_v1';

/**
 * FlaskRestSecurityAdapter
 * Connects directly to the Python Flask + SQLite + OWASP ZAP backend (/backend)
 * when VITE_API_MODE="flask" is configured.
 */
export class FlaskRestSecurityAdapter implements SecurityApiAdapter {
  private readonly baseUrl: string;

  constructor(baseUrl: string) {
    this.baseUrl = baseUrl.replace(/\/+$/, '');
  }

  private getToken(): string | null {
    return window.localStorage.getItem(TOKEN_STORAGE_KEY);
  }

  private setToken(token: string | null): void {
    if (token) {
      window.localStorage.setItem(TOKEN_STORAGE_KEY, token);
    } else {
      window.localStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  }

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const token = this.getToken();
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      ...(init.headers as Record<string, string> | undefined),
    };
    if (token) {
      headers.Authorization = `Bearer ${token}`;
    }

    const res = await fetch(`${this.baseUrl}${path}`, {
      ...init,
      headers,
    });

    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `Request failed with status ${res.status}`);
    }
    return data as T;
  }

  async getSession(): Promise<UserAccount | null> {
    if (!this.getToken()) return null;
    try {
      const res = await this.request<{ user: UserAccount }>('/api/auth/me');
      return res.user;
    } catch {
      this.setToken(null);
      return null;
    }
  }

  async login(payload: LoginPayload): Promise<UserAccount> {
    const res = await this.request<{ user: UserAccount; token: string }>(
      '/api/auth/login',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      }
    );
    this.setToken(res.token);
    return res.user;
  }

  async loginDemo(): Promise<UserAccount> {
    return this.login({
      email: 'analyst@securescan.demo',
      password: 'SecureDemo!2026',
    });
  }

  async register(payload: RegisterPayload): Promise<UserAccount> {
    const res = await this.request<{ user: UserAccount; token: string }>(
      '/api/auth/register',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      }
    );
    this.setToken(res.token);
    return res.user;
  }

  async logout(): Promise<void> {
    this.setToken(null);
  }

  async listAuthorizedTargets(): Promise<AuthorizedTarget[]> {
    return this.request<AuthorizedTarget[]>('/api/targets');
  }

  async authorizeCustomTarget(
    url: string,
    label: string
  ): Promise<AuthorizedTarget> {
    return this.request<AuthorizedTarget>('/api/targets', {
      method: 'POST',
      body: JSON.stringify({ url, label, ownershipAttested: true }),
    });
  }

  async validateTargetUrl(url: string): Promise<TargetValidationResult> {
    const targets = await this.listAuthorizedTargets();
    try {
      const parsed = new URL(
        /^https?:\/\//i.test(url.trim()) ? url.trim() : `https://${url.trim()}`
      );
      const hostname = parsed.hostname.toLowerCase();
      const matchedTarget = targets.find(
        (t) => t.hostname.toLowerCase() === hostname
      );
      return {
        valid: true,
        authorized: Boolean(matchedTarget),
        normalizedUrl: `${parsed.protocol}//${parsed.host}`,
        hostname,
        matchedTarget,
        reason: matchedTarget
          ? undefined
          : 'Target must be registered in your authorized allowlist.',
      };
    } catch {
      return { valid: false, authorized: false, reason: 'Invalid URL format.' };
    }
  }

  async listScans(): Promise<ScanRecord[]> {
    return this.request<ScanRecord[]>('/api/scans');
  }

  async getScanById(scanId: string): Promise<ScanRecord | null> {
    const scans = await this.listScans();
    return scans.find((s) => s.id === scanId) ?? null;
  }

  async listFindingsByScan(scanId: string): Promise<VulnerabilityFinding[]> {
    return this.request<VulnerabilityFinding[]>(`/api/scans/${scanId}/findings`);
  }

  async listAllFindings(): Promise<VulnerabilityFinding[]> {
    return this.request<VulnerabilityFinding[]>('/api/findings');
  }

  async executeSimulatedScan(
    payload: StartScanPayload,
    onProgress?: (stageIndex: number, progress: number, statusText: string) => void
  ): Promise<{ scan: ScanRecord; findings: VulnerabilityFinding[] }> {
    onProgress?.(0, 20, 'Submitting authorized scan job to Flask + OWASP ZAP');
    const result = await this.request<{
      scan: ScanRecord;
      findings: VulnerabilityFinding[];
    }>('/api/scans', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    onProgress?.(3, 100, 'OWASP ZAP assessment stored in SQLite');
    return result;
  }

  async deleteScan(scanId: string): Promise<void> {
    await this.request(`/api/scans/${scanId}`, { method: 'DELETE' });
  }
}
