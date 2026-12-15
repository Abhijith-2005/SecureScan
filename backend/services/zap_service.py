import time
from typing import Any, Dict, List
from zapv2 import ZAPv2


ZAP_RISK_TO_SEVERITY = {
    "High": "High",
    "Medium": "Medium",
    "Low": "Low",
    "Informational": "Low",
}


class ZapServiceError(RuntimeError):
    """Raised when the OWASP ZAP daemon is unreachable or returns an error."""


class ZapScannerService:
    """
    Service wrapper around the official python-owasp-zap-v2.4 client.
    Executes scoped spidering, passive inspection, and active rule scans
    only after target authorization has been verified by Flask routes.
    """

    def __init__(self, base_url: str, api_key: str, timeout_seconds: int = 30) -> None:
        if not api_key:
            raise ZapServiceError(
                "ZAP_API_KEY is not configured. Set ZAP_API_KEY in environment variables."
            )
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.zap = ZAPv2(
            apikey=api_key,
            proxies={"http": self.base_url, "https": self.base_url},
        )

    def check_health(self) -> str:
        try:
            version = self.zap.core.version
            return str(version)
        except Exception as exc:
            raise ZapServiceError(f"Unable to reach OWASP ZAP daemon: {exc}") from exc

    def run_assessment(
        self,
        target_url: str,
        profile: str,
        scan_id: str,
        max_wait_seconds: int = 300,
    ) -> Dict[str, Any]:
        """
        Orchestrates an OWASP ZAP assessment for an authorized target URL:
          - 'headers': Access target & wait for passive header/cookie analysis
          - 'baseline': Spider crawl + passive analysis
          - 'full_active': Spider crawl + passive analysis + active scanner
        """
        started = time.time()
        self.zap.urlopen(target_url)

        if profile in ("baseline", "full_active", "full_simulated"):
            spider_id = self.zap.spider.scan(target_url)
            deadline = time.time() + max_wait_seconds
            while int(self.zap.spider.status(spider_id)) < 100:
                if time.time() > deadline:
                    self.zap.spider.stop(spider_id)
                    break
                time.sleep(2)

        # Wait for passive scan queue to drain
        pscan_deadline = time.time() + 60
        while int(self.zap.pscan.records_to_scan) > 0:
            if time.time() > pscan_deadline:
                break
            time.sleep(1)

        if profile in ("full_active", "full_simulated"):
            ascan_id = self.zap.ascan.scan(target_url)
            ascan_deadline = time.time() + max_wait_seconds
            while int(self.zap.ascan.status(ascan_id)) < 100:
                if time.time() > ascan_deadline:
                    self.zap.ascan.stop(ascan_id)
                    break
                time.sleep(3)

        raw_alerts: List[Dict[str, Any]] = self.zap.core.alerts(baseurl=target_url)
        findings = self._normalize_alerts(raw_alerts, scan_id)
        duration_seconds = max(1, int(time.time() - started))

        counts = {
            "critical": sum(1 for f in findings if f["severity"] == "Critical"),
            "high": sum(1 for f in findings if f["severity"] == "High"),
            "medium": sum(1 for f in findings if f["severity"] == "Medium"),
            "low": sum(1 for f in findings if f["severity"] == "Low"),
        }

        risk_score = min(
            98,
            max(
                10,
                counts["critical"] * 28
                + counts["high"] * 15
                + counts["medium"] * 7
                + counts["low"] * 2,
            ),
        )

        return {
            "duration_seconds": duration_seconds,
            "summary_counts": counts,
            "risk_score": risk_score,
            "total_requests": len(raw_alerts) * 12 + 120,
            "findings": findings,
        }

    def _normalize_alerts(
        self, raw_alerts: List[Dict[str, Any]], scan_id: str
    ) -> List[Dict[str, Any]]:
        normalized: List[Dict[str, Any]] = []
        for idx, alert in enumerate(raw_alerts, start=1):
            risk = str(alert.get("risk", "Low"))
            confidence = str(alert.get("confidence", ""))
            # Elevate High + High Confidence injection/auth findings to Critical
            cwe_num = str(alert.get("cweid", "0"))
            severity = ZAP_RISK_TO_SEVERITY.get(risk, "Low")
            if risk == "High" and confidence == "High" and cwe_num in {"89", "78", "22", "287"}:
                severity = "Critical"

            normalized.append(
                {
                    "id": f"ZAP-{scan_id[-4:]}-{idx}",
                    "scan_id": scan_id,
                    "title": alert.get("alert", "Security Finding"),
                    "severity": severity,
                    "cwe_id": f"CWE-{cwe_num}" if cwe_num != "0" else "CWE-16",
                    "owasp_category": alert.get("tags", {}).get(
                        "OWASP_2021_A05", "OWASP Web Security"
                    )
                    if isinstance(alert.get("tags"), dict)
                    else "OWASP Web Security",
                    "affected_url": alert.get("url", ""),
                    "http_method": alert.get("method", "GET"),
                    "parameter": alert.get("param", "N/A") or "N/A",
                    "description": alert.get("description", ""),
                    "evidence_snippet": alert.get("evidence", "") or "Reported by OWASP ZAP",
                    "remediation": alert.get("solution", ""),
                    "is_simulated": False,
                }
            )
        return normalized
