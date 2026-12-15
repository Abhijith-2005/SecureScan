import { jsPDF } from 'jspdf';
import { ScanRecord, VulnerabilityFinding } from '../types/security';

const SEVERITY_COLORS: Record<string, [number, number, number]> = {
  Critical: [225, 29, 72],
  High: [234, 88, 12],
  Medium: [217, 119, 6],
  Low: [8, 145, 178],
};

function formatDateUtc(iso: string): string {
  return new Date(iso).toLocaleString('en-US', {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    timeZoneName: 'short',
  });
}

function getProfileLabel(profile: ScanRecord['profile']): string {
  switch (profile) {
    case 'headers':
      return 'Passive Header Audit (Simulated)';
    case 'baseline':
      return 'OWASP Baseline Check (Simulated)';
    case 'full_simulated':
      return 'Full Active Rule Simulation';
  }
}

export function generateScanPdfReport(
  scan: ScanRecord,
  findings: VulnerabilityFinding[]
): void {
  const doc = new jsPDF({
    orientation: 'portrait',
    unit: 'mm',
    format: 'a4',
  });

  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const margin = 18;
  const contentWidth = pageWidth - margin * 2;
  let y = 22;

  const drawPageHeader = () => {
    doc.setFillColor(11, 17, 32);
    doc.rect(0, 0, pageWidth, 14, 'F');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(8.5);
    doc.setTextColor(34, 211, 238);
    doc.text('SECURESCAN', margin, 9);

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.5);
    doc.setTextColor(203, 213, 225);
    doc.text(
      'SIMULATED SECURITY ASSESSMENT REPORT — DEMO DATA ONLY',
      pageWidth - margin,
      9,
      { align: 'right' }
    );
  };

  const ensureSpace = (neededMm: number) => {
    if (y + neededMm > pageHeight - 18) {
      doc.addPage();
      drawPageHeader();
      y = 24;
    }
  };

  const addWrappedText = (
    text: string,
    x: number,
    maxWidth: number,
    lineHeight: number,
    fontSize: number,
    color: [number, number, number],
    fontStyle: 'normal' | 'bold' = 'normal'
  ) => {
    doc.setFont('helvetica', fontStyle);
    doc.setFontSize(fontSize);
    doc.setTextColor(color[0], color[1], color[2]);
    const lines = doc.splitTextToSize(text, maxWidth) as string[];
    for (const line of lines) {
      ensureSpace(lineHeight + 2);
      doc.text(line, x, y);
      y += lineHeight;
    }
  };

  // Page 1 Header
  drawPageHeader();

  // Title Block
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(20);
  doc.setTextColor(15, 23, 42);
  doc.text('Web Application Security Assessment', margin, y);
  y += 7;

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);
  doc.setTextColor(71, 85, 105);
  doc.text(
    `Target: ${scan.targetUrl}  ·  Scan ID: ${scan.id}`,
    margin,
    y
  );
  y += 8;

  // Simulation Notice Box
  doc.setFillColor(239, 246, 255);
  doc.setDrawColor(59, 130, 246);
  doc.roundedRect(margin, y, contentWidth, 14, 1.5, 1.5, 'FD');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.5);
  doc.setTextColor(30, 64, 175);
  doc.text('SIMULATION DISCLOSURE', margin + 4, y + 5.5);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.5);
  doc.setTextColor(30, 41, 59);
  doc.text(
    'This document contains simulated scan telemetry generated for authorized assessment demonstration. No live exploit probes were executed.',
    margin + 4,
    y + 10.5
  );
  y += 22;

  // Section 1: Executive Summary
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(13);
  doc.setTextColor(15, 23, 42);
  doc.text('1. Executive Summary', margin, y);
  y += 3;
  doc.setDrawColor(203, 213, 225);
  doc.line(margin, y, pageWidth - margin, y);
  y += 7;

  const metaRows: [string, string][] = [
    ['Authorized Target', scan.targetUrl],
    ['Scan Profile', getProfileLabel(scan.profile)],
    ['Initiated By', `${scan.initiatedBy} (Authorization Confirmed)`],
    ['Assessment Date', formatDateUtc(scan.completedAt)],
    ['Simulated Duration', `${scan.durationSeconds}s (${scan.totalRequestsSimulated.toLocaleString()} simulated requests)`],
    ['Composite Risk Score', `${scan.riskScore} / 100`],
  ];

  doc.setFontSize(9.5);
  for (const [label, value] of metaRows) {
    ensureSpace(6);
    doc.setFont('helvetica', 'bold');
    doc.setTextColor(51, 65, 85);
    doc.text(`${label}:`, margin, y);
    doc.setFont('helvetica', 'normal');
    doc.setTextColor(15, 23, 42);
    doc.text(value, margin + 45, y);
    y += 5.5;
  }

  y += 4;

  // Severity Breakdown Summary Boxes
  ensureSpace(24);
  const boxWidth = (contentWidth - 9) / 4;
  const stats: { label: string; count: number; color: [number, number, number] }[] = [
    { label: 'CRITICAL', count: scan.summaryCounts.critical, color: [225, 29, 72] },
    { label: 'HIGH', count: scan.summaryCounts.high, color: [234, 88, 12] },
    { label: 'MEDIUM', count: scan.summaryCounts.medium, color: [217, 119, 6] },
    { label: 'LOW', count: scan.summaryCounts.low, color: [8, 145, 178] },
  ];

  stats.forEach((stat, idx) => {
    const bx = margin + idx * (boxWidth + 3);
    doc.setFillColor(248, 250, 252);
    doc.setDrawColor(226, 232, 240);
    doc.roundedRect(bx, y, boxWidth, 17, 1.5, 1.5, 'FD');

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(7.5);
    doc.setTextColor(stat.color[0], stat.color[1], stat.color[2]);
    doc.text(stat.label, bx + 4, y + 5.5);

    doc.setFontSize(14);
    doc.setTextColor(15, 23, 42);
    doc.text(String(stat.count), bx + 4, y + 13.5);
  });

  y += 24;

  // Executive Risk Narrative
  const totalFindings = findings.length;
  const narrative = `During this simulated assessment of ${scan.targetHostname}, SecureScan categorized ${totalFindings} total findings (${scan.summaryCounts.critical} Critical, ${scan.summaryCounts.high} High, ${scan.summaryCounts.medium} Medium, ${scan.summaryCounts.low} Low). Immediate engineering priority should focus on resolving Critical and High severity items affecting input handling, authorization checks, and HTTP security headers prior to production release.`;
  addWrappedText(narrative, margin, contentWidth, 5, 9.5, [51, 65, 85], 'normal');
  y += 6;

  // Section 2: Full Technical Findings
  ensureSpace(16);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(13);
  doc.setTextColor(15, 23, 42);
  doc.text('2. Technical Vulnerability Findings', margin, y);
  y += 3;
  doc.setDrawColor(203, 213, 225);
  doc.line(margin, y, pageWidth - margin, y);
  y += 8;

  if (findings.length === 0) {
    addWrappedText(
      'No vulnerabilities were recorded for this scan record.',
      margin,
      contentWidth,
      5,
      9.5,
      [71, 85, 105]
    );
  } else {
    findings.forEach((finding, index) => {
      ensureSpace(44);

      const sevColor = SEVERITY_COLORS[finding.severity] ?? [71, 85, 105];
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(10.5);
      doc.setTextColor(15, 23, 42);
      const heading = `${String(index + 1).padStart(2, '0')}. ${finding.title}`;
      const headingLines = doc.splitTextToSize(heading, contentWidth - 24) as string[];
      doc.text(headingLines, margin, y);

      doc.setFontSize(8.5);
      doc.setTextColor(sevColor[0], sevColor[1], sevColor[2]);
      doc.text(finding.severity.toUpperCase(), pageWidth - margin, y, { align: 'right' });
      y += headingLines.length * 5 + 1.5;

      doc.setFont('helvetica', 'normal');
      doc.setFontSize(8.5);
      doc.setTextColor(71, 85, 105);
      doc.text(
        `${finding.cweId}  ·  ${finding.owaspCategory}  ·  ${finding.httpMethod} (${finding.parameter})`,
        margin,
        y
      );
      y += 4.5;

      addWrappedText(
        `Affected URL: ${finding.affectedUrl}`,
        margin,
        contentWidth,
        4.2,
        8.5,
        [30, 64, 175],
        'bold'
      );
      y += 1.5;

      addWrappedText(
        `Description: ${finding.description}`,
        margin,
        contentWidth,
        4.5,
        9,
        [51, 65, 85],
        'normal'
      );
      y += 1.5;

      addWrappedText(
        `Simulated Evidence: ${finding.evidenceSnippet}`,
        margin,
        contentWidth,
        4.2,
        8.2,
        [71, 85, 105],
        'normal'
      );
      y += 1.5;

      addWrappedText(
        `Suggested Remediation: ${finding.remediation}`,
        margin,
        contentWidth,
        4.5,
        9,
        [15, 23, 42],
        'normal'
      );

      y += 4;
      doc.setDrawColor(226, 232, 240);
      doc.line(margin, y, pageWidth - margin, y);
      y += 6;
    });
  }

  // Page numbers
  const totalPages = doc.getNumberOfPages();
  for (let i = 1; i <= totalPages; i += 1) {
    doc.setPage(i);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8);
    doc.setTextColor(100, 116, 139);
    doc.text(
      `SecureScan Simulated Assessment  ·  ${scan.id}  ·  Page ${i} of ${totalPages}`,
      pageWidth / 2,
      pageHeight - 8,
      { align: 'center' }
    );
  }

  const safeHost = scan.targetHostname.replace(/[^a-z0-9.-]/gi, '_');
  doc.save(`securescan-report-${safeHost}-${scan.id}.pdf`);
}
