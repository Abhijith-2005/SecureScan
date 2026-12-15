import {
  AuthorizedTarget,
  ScanRecord,
  UserAccount,
  VulnerabilityFinding,
} from '../types/security';

export const DEMO_ACCOUNT: UserAccount = {
  id: 'usr_demo_analyst',
  fullName: 'Elena Vance',
  email: 'analyst@securescan.demo',
  organization: 'SecureScan Evaluation Lab',
  role: 'Lead AppSec Analyst',
  createdAt: '2026-11-01T09:00:00Z',
};

export const INITIAL_AUTHORIZED_TARGETS: AuthorizedTarget[] = [
  {
    id: 'tgt_sandbox_juice',
    url: 'https://juice-shop.sandbox.securescan.local',
    hostname: 'juice-shop.sandbox.securescan.local',
    label: 'OWASP Juice Shop Sandbox',
    verificationMethod: 'preset_sandbox',
    authorizedBy: 'SecureScan Platform',
    verifiedAt: '2026-11-01T08:00:00Z',
  },
  {
    id: 'tgt_acme_staging',
    url: 'https://staging-portal.acme-fintech.example',
    hostname: 'staging-portal.acme-fintech.example',
    label: 'Acme FinTech Staging Portal',
    verificationMethod: 'preset_sandbox',
    authorizedBy: 'SecureScan Platform',
    verifiedAt: '2026-11-12T10:30:00Z',
  },
  {
    id: 'tgt_novamed_api',
    url: 'https://api-gateway.novamed.example',
    hostname: 'api-gateway.novamed.example',
    label: 'NovaMed Health API Gateway',
    verificationMethod: 'preset_sandbox',
    authorizedBy: 'SecureScan Platform',
    verifiedAt: '2026-11-20T14:15:00Z',
  },
  {
    id: 'tgt_retailflow_checkout',
    url: 'https://checkout-demo.retailflow.example',
    hostname: 'checkout-demo.retailflow.example',
    label: 'RetailFlow Checkout Sandbox',
    verificationMethod: 'preset_sandbox',
    authorizedBy: 'SecureScan Platform',
    verifiedAt: '2026-12-01T11:00:00Z',
  },
];

export const INITIAL_SCANS: ScanRecord[] = [
  {
    id: 'SCAN-2026-104',
    targetUrl: 'https://staging-portal.acme-fintech.example',
    targetHostname: 'staging-portal.acme-fintech.example',
    profile: 'full_simulated',
    status: 'completed',
    isSimulated: true,
    startedAt: '2026-12-14T16:20:00Z',
    completedAt: '2026-12-14T16:22:18Z',
    durationSeconds: 138,
    summaryCounts: { critical: 1, high: 2, medium: 2, low: 1 },
    riskScore: 74,
    totalRequestsSimulated: 1420,
    initiatedBy: 'Elena Vance',
    authorizationConfirmed: true,
  },
  {
    id: 'SCAN-2026-103',
    targetUrl: 'https://api-gateway.novamed.example',
    targetHostname: 'api-gateway.novamed.example',
    profile: 'baseline',
    status: 'completed',
    isSimulated: true,
    startedAt: '2026-12-12T11:05:00Z',
    completedAt: '2026-12-12T11:06:34Z',
    durationSeconds: 94,
    summaryCounts: { critical: 0, high: 2, medium: 2, low: 1 },
    riskScore: 58,
    totalRequestsSimulated: 890,
    initiatedBy: 'Elena Vance',
    authorizationConfirmed: true,
  },
  {
    id: 'SCAN-2026-102',
    targetUrl: 'https://juice-shop.sandbox.securescan.local',
    targetHostname: 'juice-shop.sandbox.securescan.local',
    profile: 'full_simulated',
    status: 'completed',
    isSimulated: true,
    startedAt: '2026-12-10T09:40:00Z',
    completedAt: '2026-12-10T09:42:55Z',
    durationSeconds: 175,
    summaryCounts: { critical: 2, high: 2, medium: 2, low: 1 },
    riskScore: 86,
    totalRequestsSimulated: 1840,
    initiatedBy: 'Elena Vance',
    authorizationConfirmed: true,
  },
  {
    id: 'SCAN-2026-101',
    targetUrl: 'https://checkout-demo.retailflow.example',
    targetHostname: 'checkout-demo.retailflow.example',
    profile: 'headers',
    status: 'completed',
    isSimulated: true,
    startedAt: '2026-12-07T14:12:00Z',
    completedAt: '2026-12-07T14:12:48Z',
    durationSeconds: 48,
    summaryCounts: { critical: 0, high: 1, medium: 2, low: 2 },
    riskScore: 42,
    totalRequestsSimulated: 320,
    initiatedBy: 'Elena Vance',
    authorizationConfirmed: true,
  },
  {
    id: 'SCAN-2026-100',
    targetUrl: 'https://unverified-external-bank.example',
    targetHostname: 'unverified-external-bank.example',
    profile: 'baseline',
    status: 'blocked',
    isSimulated: true,
    startedAt: '2026-12-05T18:02:00Z',
    completedAt: '2026-12-05T18:02:00Z',
    durationSeconds: 0,
    summaryCounts: { critical: 0, high: 0, medium: 0, low: 0 },
    riskScore: 0,
    totalRequestsSimulated: 0,
    initiatedBy: 'Elena Vance',
    authorizationConfirmed: false,
  },
];

export const INITIAL_FINDINGS: VulnerabilityFinding[] = [
  // SCAN-2026-104 (1 Critical, 2 High, 2 Medium, 1 Low)
  {
    id: 'VULN-401',
    scanId: 'SCAN-2026-104',
    title: 'SQL Injection in Account Ledger Filter',
    severity: 'Critical',
    cweId: 'CWE-89',
    owaspCategory: 'A03:2021 Injection',
    affectedUrl: 'https://staging-portal.acme-fintech.example/api/v1/ledger/search',
    httpMethod: 'GET',
    parameter: 'accountRef',
    description:
      'Simulated parameterized payload probing indicated unsanitized string concatenation in the account reference filter, allowing boolean-based conditional SQL responses.',
    evidenceSnippet:
      "GET /api/v1/ledger/search?accountRef=AC-102'%20OR%201=1-- HTTP/1.1 -> 200 OK (48 rows returned vs baseline 1)",
    remediation:
      'Replace dynamic query concatenation with parameterized prepared statements or ORM bound parameters, and enforce strict alphanumeric validation on accountRef.',
    remediationCode:
      'cursor.execute("SELECT id, balance FROM ledger WHERE account_ref = ?", (account_ref,))',
    isSimulated: true,
  },
  {
    id: 'VULN-402',
    scanId: 'SCAN-2026-104',
    title: 'Broken Object Level Authorization (BOLA) on Statement Export',
    severity: 'High',
    cweId: 'CWE-639',
    owaspCategory: 'A01:2021 Broken Access Control',
    affectedUrl: 'https://staging-portal.acme-fintech.example/api/v1/statements/98412',
    httpMethod: 'GET',
    parameter: 'statementId',
    description:
      'Simulated horizontal privilege test suggests sequential statement identifiers can be queried without verifying ownership against the authenticated session principal.',
    evidenceSnippet:
      'GET /api/v1/statements/98411 with Session User B -> 200 OK (Returned statement belonging to User A)',
    remediation:
      'Enforce server-side ownership checks binding the requested statement record to the authenticated user ID from the verified session token, and prefer non-sequential UUIDs.',
    remediationCode:
      'SELECT * FROM statements WHERE id = :id AND owner_user_id = :current_user_id',
    isSimulated: true,
  },
  {
    id: 'VULN-403',
    scanId: 'SCAN-2026-104',
    title: 'Reflected Cross-Site Scripting (XSS) in Transfer Memo Preview',
    severity: 'High',
    cweId: 'CWE-79',
    owaspCategory: 'A03:2021 Injection',
    affectedUrl: 'https://staging-portal.acme-fintech.example/transfers/confirm',
    httpMethod: 'GET',
    parameter: 'memo',
    description:
      'Simulated input reflection analysis detected unescaped rendering of the memo query parameter inside the confirmation template context.',
    evidenceSnippet:
      'Reflected payload marker <svg/onload=...> preserved unencoded inside <div class="memo-preview">',
    remediation:
      'Apply context-aware HTML output encoding on all user-supplied parameters and enforce a strict Content-Security-Policy blocking inline script execution.',
    isSimulated: true,
  },
  {
    id: 'VULN-404',
    scanId: 'SCAN-2026-104',
    title: 'Missing Content-Security-Policy (CSP) Header',
    severity: 'Medium',
    cweId: 'CWE-693',
    owaspCategory: 'A05:2021 Security Misconfiguration',
    affectedUrl: 'https://staging-portal.acme-fintech.example/',
    httpMethod: 'GET',
    parameter: 'Response Header',
    description:
      'Passive header inspection did not detect a Content-Security-Policy header, increasing exposure if an injection or third-party script tampering flaw occurs.',
    evidenceSnippet:
      'HTTP/1.1 200 OK | Content-Security-Policy: <missing> | X-Content-Type-Options: nosniff',
    remediation:
      "Configure a restrictive Content-Security-Policy header restricting script-src to 'self' and trusted nonces, and set frame-ancestors 'none'.",
    remediationCode:
      "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none';",
    isSimulated: true,
  },
  {
    id: 'VULN-405',
    scanId: 'SCAN-2026-104',
    title: 'Session Cookie Missing SameSite=Strict Attribute',
    severity: 'Medium',
    cweId: 'CWE-1275',
    owaspCategory: 'A07:2021 Identification and Authentication Failures',
    affectedUrl: 'https://staging-portal.acme-fintech.example/auth/login',
    httpMethod: 'POST',
    parameter: 'Set-Cookie: sid',
    description:
      'The primary authentication cookie sets HttpOnly and Secure flags but omits an explicit SameSite attribute, leaving state-changing endpoints dependent on browser defaults.',
    evidenceSnippet: 'Set-Cookie: sid=demo_tok_98a7; Path=/; Secure; HttpOnly',
    remediation:
      'Explicitly set SameSite=Lax or SameSite=Strict on authentication cookies and enforce anti-CSRF tokens on all state-mutating requests.',
    isSimulated: true,
  },
  {
    id: 'VULN-406',
    scanId: 'SCAN-2026-104',
    title: 'Server Version Banner Exposed in HTTP Headers',
    severity: 'Low',
    cweId: 'CWE-200',
    owaspCategory: 'A05:2021 Security Misconfiguration',
    affectedUrl: 'https://staging-portal.acme-fintech.example/',
    httpMethod: 'GET',
    parameter: 'Server / X-Powered-By',
    description:
      'Response headers disclose exact reverse proxy and runtime version strings, aiding automated reconnaissance and targeted exploit fingerprinting.',
    evidenceSnippet: 'Server: nginx/1.22.1 | X-Powered-By: Flask/2.3.2',
    remediation:
      'Disable server_tokens in nginx and strip X-Powered-By headers at the gateway layer.',
    isSimulated: true,
  },

  // SCAN-2026-103 (0 Critical, 2 High, 2 Medium, 1 Low)
  {
    id: 'VULN-301',
    scanId: 'SCAN-2026-103',
    title: 'Permissive CORS Policy Reflecting Arbitrary Origin with Credentials',
    severity: 'High',
    cweId: 'CWE-942',
    owaspCategory: 'A05:2021 Security Misconfiguration',
    affectedUrl: 'https://api-gateway.novamed.example/v2/patients/profile',
    httpMethod: 'OPTIONS',
    parameter: 'Origin Header',
    description:
      'Simulated cross-origin preflight requests showed the API reflecting an untrusted Origin header while returning Access-Control-Allow-Credentials: true.',
    evidenceSnippet:
      'Request Origin: https://untrusted.example -> Access-Control-Allow-Origin: https://untrusted.example, Allow-Credentials: true',
    remediation:
      'Validate Origin headers against a strict server-side allowlist of trusted domain origins and never combine dynamic origin reflection with credentialed responses.',
    isSimulated: true,
  },
  {
    id: 'VULN-302',
    scanId: 'SCAN-2026-103',
    title: 'Missing Rate Limiting on Password Reset Endpoint',
    severity: 'High',
    cweId: 'CWE-307',
    owaspCategory: 'A07:2021 Identification and Authentication Failures',
    affectedUrl: 'https://api-gateway.novamed.example/v2/auth/reset-otp',
    httpMethod: 'POST',
    parameter: 'otpCode',
    description:
      'Simulated burst testing indicated no throttling or exponential backoff after consecutive invalid OTP verification attempts.',
    evidenceSnippet:
      '25 consecutive simulated POST attempts returned HTTP 401 without HTTP 429 Too Many Requests',
    remediation:
      'Enforce per-account and per-IP sliding-window rate limits, invalidate OTP codes after 5 failed attempts, and log anomalous spikes.',
    isSimulated: true,
  },
  {
    id: 'VULN-303',
    scanId: 'SCAN-2026-103',
    title: 'HTTP Strict-Transport-Security (HSTS) Max-Age Below Threshold',
    severity: 'Medium',
    cweId: 'CWE-319',
    owaspCategory: 'A02:2021 Cryptographic Failures',
    affectedUrl: 'https://api-gateway.novamed.example/',
    httpMethod: 'GET',
    parameter: 'Strict-Transport-Security',
    description:
      'The Strict-Transport-Security header specifies a short max-age of 86400 seconds without includeSubDomains.',
    evidenceSnippet: 'Strict-Transport-Security: max-age=86400',
    remediation:
      'Set Strict-Transport-Security to max-age=31536000; includeSubDomains; preload.',
    isSimulated: true,
  },
  {
    id: 'VULN-304',
    scanId: 'SCAN-2026-103',
    title: 'Verbose JSON Exception Stack Trace in 500 Response',
    severity: 'Medium',
    cweId: 'CWE-209',
    owaspCategory: 'A05:2021 Security Misconfiguration',
    affectedUrl: 'https://api-gateway.novamed.example/v2/appointments/export',
    httpMethod: 'POST',
    parameter: 'format',
    description:
      'Malformed payload simulation triggered an unhandled exception returning internal file paths and library versions in the JSON error body.',
    evidenceSnippet:
      '{"error":"ValueError","trace":"/opt/novamed/app/routes/export.py line 114"}',
    remediation:
      'Return generic correlation-ID error payloads in production/staging environments and route full stack traces exclusively to server-side logs.',
    isSimulated: true,
  },
  {
    id: 'VULN-305',
    scanId: 'SCAN-2026-103',
    title: 'Missing X-Content-Type-Options: nosniff Header',
    severity: 'Low',
    cweId: 'CWE-16',
    owaspCategory: 'A05:2021 Security Misconfiguration',
    affectedUrl: 'https://api-gateway.novamed.example/v2/docs',
    httpMethod: 'GET',
    parameter: 'Response Header',
    description:
      'Documentation endpoints do not emit X-Content-Type-Options: nosniff, permitting legacy MIME sniffing.',
    evidenceSnippet: 'X-Content-Type-Options: <missing>',
    remediation: 'Add X-Content-Type-Options: nosniff globally on all gateway responses.',
    isSimulated: true,
  },

  // SCAN-2026-102 (2 Critical, 2 High, 2 Medium, 1 Low)
  {
    id: 'VULN-201',
    scanId: 'SCAN-2026-102',
    title: 'Authentication Bypass via SQL Injection in Login Form',
    severity: 'Critical',
    cweId: 'CWE-89',
    owaspCategory: 'A03:2021 Injection',
    affectedUrl: 'https://juice-shop.sandbox.securescan.local/rest/user/login',
    httpMethod: 'POST',
    parameter: 'email',
    description:
      'Simulated authentication fuzzing reproduced a classic SQL injection bypass allowing arbitrary account sign-in without a valid password.',
    evidenceSnippet:
      "POST {\"email\":\"admin@juice-sh.op'--\",\"password\":\"x\"} -> 200 OK (JWT issued)",
    remediation:
      'Use parameterized database queries for credential lookup and separate password hash verification via bcrypt or Argon2id.',
    isSimulated: true,
  },
  {
    id: 'VULN-202',
    scanId: 'SCAN-2026-102',
    title: 'Path Traversal in Static Asset Download Handler',
    severity: 'Critical',
    cweId: 'CWE-22',
    owaspCategory: 'A01:2021 Broken Access Control',
    affectedUrl: 'https://juice-shop.sandbox.securescan.local/ftp',
    httpMethod: 'GET',
    parameter: 'file',
    description:
      'Simulated directory traversal sequence reached restricted configuration artifacts outside the intended public download root.',
    evidenceSnippet:
      'GET /ftp?file=package.json.bak%2500.md -> 200 OK (Restricted manifest exposed)',
    remediation:
      'Canonicalize paths using path.resolve(), verify the resolved path starts with the allowlisted base directory, and reject null bytes.',
    isSimulated: true,
  },
  {
    id: 'VULN-203',
    scanId: 'SCAN-2026-102',
    title: 'Stored Cross-Site Scripting (XSS) in Product Review Comment',
    severity: 'High',
    cweId: 'CWE-79',
    owaspCategory: 'A03:2021 Injection',
    affectedUrl: 'https://juice-shop.sandbox.securescan.local/api/Reviews',
    httpMethod: 'PUT',
    parameter: 'message',
    description:
      'Simulated stored payload validation confirmed HTML event-handler markup persists unsanitized and executes when product pages render.',
    evidenceSnippet:
      'Stored review payload <iframe src="javascript:..."> rendered raw in DOM',
    remediation:
      'Sanitize rich text server-side using a strict allowlist parser and render untrusted strings solely as escaped text nodes.',
    isSimulated: true,
  },
  {
    id: 'VULN-204',
    scanId: 'SCAN-2026-102',
    title: 'Weak JWT Signing Secret Susceptible to Offline Guessing',
    severity: 'High',
    cweId: 'CWE-326',
    owaspCategory: 'A02:2021 Cryptographic Failures',
    affectedUrl: 'https://juice-shop.sandbox.securescan.local/rest/user/whoami',
    httpMethod: 'GET',
    parameter: 'Authorization: Bearer',
    description:
      'Simulated token inspection flagged short HS256 symmetric signing keys vulnerable to offline brute-force recovery.',
    evidenceSnippet: 'JWT Header {"alg":"HS256","typ":"JWT"} | Entropy check below 256-bit threshold',
    remediation:
      'Rotate to asymmetric RS256/EdDSA signing keys or a cryptographically random 256-bit secret stored in a secrets manager.',
    isSimulated: true,
  },
  {
    id: 'VULN-205',
    scanId: 'SCAN-2026-102',
    title: 'Missing Anti-CSRF Token on Basket Quantity Update',
    severity: 'Medium',
    cweId: 'CWE-352',
    owaspCategory: 'A01:2021 Broken Access Control',
    affectedUrl: 'https://juice-shop.sandbox.securescan.local/api/BasketItems',
    httpMethod: 'POST',
    parameter: 'CSRF Token',
    description:
      'State-changing basket requests rely on ambient browser state without validating an anti-CSRF synchronizer token.',
    evidenceSnippet: 'POST /api/BasketItems succeeded without X-CSRF-Token header',
    remediation:
      'Implement per-session anti-CSRF tokens verified server-side alongside SameSite=Lax cookies.',
    isSimulated: true,
  },
  {
    id: 'VULN-206',
    scanId: 'SCAN-2026-102',
    title: 'Publicly Accessible Metrics & Health Endpoint',
    severity: 'Medium',
    cweId: 'CWE-200',
    owaspCategory: 'A05:2021 Security Misconfiguration',
    affectedUrl: 'https://juice-shop.sandbox.securescan.local/metrics',
    httpMethod: 'GET',
    parameter: 'Endpoint Access',
    description:
      'Operational Prometheus metrics are exposed without authentication, leaking internal route counts and process uptime.',
    evidenceSnippet: 'GET /metrics -> 200 OK (process_cpu_seconds_total exposed)',
    remediation:
      'Restrict /metrics to internal VPC scraping subnets or require bearer service authentication.',
    isSimulated: true,
  },
  {
    id: 'VULN-207',
    scanId: 'SCAN-2026-102',
    title: 'Referrer-Policy Header Not Configured',
    severity: 'Low',
    cweId: 'CWE-200',
    owaspCategory: 'A05:2021 Security Misconfiguration',
    affectedUrl: 'https://juice-shop.sandbox.securescan.local/',
    httpMethod: 'GET',
    parameter: 'Referrer-Policy',
    description:
      'Missing Referrer-Policy may pass full query string paths to outbound external destinations.',
    evidenceSnippet: 'Referrer-Policy: <missing>',
    remediation: 'Set Referrer-Policy: strict-origin-when-cross-origin.',
    isSimulated: true,
  },

  // SCAN-2026-101 (0 Critical, 1 High, 2 Medium, 2 Low)
  {
    id: 'VULN-101',
    scanId: 'SCAN-2026-101',
    title: 'Open Redirect in Post-Checkout Return Parameter',
    severity: 'High',
    cweId: 'CWE-601',
    owaspCategory: 'A01:2021 Broken Access Control',
    affectedUrl: 'https://checkout-demo.retailflow.example/complete',
    httpMethod: 'GET',
    parameter: 'returnUrl',
    description:
      'Simulated redirect analysis showed external domains passed to returnUrl are accepted without host allowlist validation.',
    evidenceSnippet:
      'GET /complete?returnUrl=https://phishing-test.example -> 302 Location: https://phishing-test.example',
    remediation:
      'Restrict returnUrl values to relative internal paths or validate against an explicit allowlist of trusted store origins.',
    isSimulated: true,
  },
  {
    id: 'VULN-102',
    scanId: 'SCAN-2026-101',
    title: 'Missing Permissions-Policy Browser Hardening Header',
    severity: 'Medium',
    cweId: 'CWE-693',
    owaspCategory: 'A05:2021 Security Misconfiguration',
    affectedUrl: 'https://checkout-demo.retailflow.example/',
    httpMethod: 'GET',
    parameter: 'Permissions-Policy',
    description:
      'Passive header inspection found no Permissions-Policy header limiting camera, microphone, or payment APIs on embedded frames.',
    evidenceSnippet: 'Permissions-Policy: <missing>',
    remediation:
      'Configure Permissions-Policy: geolocation=(), camera=(), microphone=() across checkout routes.',
    isSimulated: true,
  },
  {
    id: 'VULN-103',
    scanId: 'SCAN-2026-101',
    title: 'Subresource Integrity (SRI) Missing on Third-Party Script',
    severity: 'Medium',
    cweId: 'CWE-353',
    owaspCategory: 'A08:2021 Software and Data Integrity Failures',
    affectedUrl: 'https://checkout-demo.retailflow.example/cart',
    httpMethod: 'GET',
    parameter: '<script src=...>',
    description:
      'External CDN script tags omit integrity hashes and crossorigin attributes.',
    evidenceSnippet: '<script src="https://cdn.retailflow-assets.example/analytics.js"></script>',
    remediation:
      'Add integrity="sha384-..." and crossorigin="anonymous" attributes or self-host third-party bundles.',
    isSimulated: true,
  },
  {
    id: 'VULN-104',
    scanId: 'SCAN-2026-101',
    title: 'Cache-Control Allows Caching on Checkout Summary Page',
    severity: 'Low',
    cweId: 'CWE-525',
    owaspCategory: 'A05:2021 Security Misconfiguration',
    affectedUrl: 'https://checkout-demo.retailflow.example/receipt',
    httpMethod: 'GET',
    parameter: 'Cache-Control',
    description:
      'Receipt responses omit no-store directives, permitting shared proxy or browser back-button caching of order summaries.',
    evidenceSnippet: 'Cache-Control: public, max-age=600',
    remediation:
      'Set Cache-Control: no-store, private on authenticated receipt and account endpoints.',
    isSimulated: true,
  },
  {
    id: 'VULN-105',
    scanId: 'SCAN-2026-101',
    title: 'Missing X-Frame-Options Legacy Clickjacking Header',
    severity: 'Low',
    cweId: 'CWE-1021',
    owaspCategory: 'A05:2021 Security Misconfiguration',
    affectedUrl: 'https://checkout-demo.retailflow.example/',
    httpMethod: 'GET',
    parameter: 'X-Frame-Options',
    description:
      'Response omits X-Frame-Options: DENY alongside CSP frame-ancestors.',
    evidenceSnippet: 'X-Frame-Options: <missing>',
    remediation:
      "Add X-Frame-Options: DENY and Content-Security-Policy: frame-ancestors 'none'.",
    isSimulated: true,
  },
];
