from typing import Any, Dict, List, Optional
from backend.database import get_connection


class SecurityRepository:
    def __init__(self, db_path: str) -> None:
        self.db_path = db_path

    def create_user(self, user: Dict[str, Any]) -> None:
        with get_connection(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO users (id, full_name, email, organization, role, password_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user["id"],
                    user["full_name"],
                    user["email"],
                    user["organization"],
                    user["role"],
                    user["password_hash"],
                    user["created_at"],
                ),
            )

    def get_user_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        with get_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE LOWER(email) = LOWER(?)",
                (email,),
            ).fetchone()
            return dict(row) if row else None

    def get_user_by_id(self, user_id: str) -> Optional[Dict[str, Any]]:
        with get_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT id, full_name, email, organization, role, created_at FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
            return dict(row) if row else None

    def list_authorized_targets(self) -> List[Dict[str, Any]]:
        with get_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT * FROM authorized_targets ORDER BY verified_at DESC"
            ).fetchall()
            return [dict(r) for r in rows]

    def get_authorized_target_by_hostname(
        self, hostname: str
    ) -> Optional[Dict[str, Any]]:
        with get_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM authorized_targets WHERE LOWER(hostname) = LOWER(?)",
                (hostname,),
            ).fetchone()
            return dict(row) if row else None

    def add_authorized_target(self, target: Dict[str, Any]) -> None:
        with get_connection(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO authorized_targets
                (id, url, hostname, label, verification_method, authorized_by, verified_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    target["id"],
                    target["url"],
                    target["hostname"],
                    target["label"],
                    target["verification_method"],
                    target["authorized_by"],
                    target["verified_at"],
                ),
            )

    def save_scan_and_findings(
        self, scan: Dict[str, Any], findings: List[Dict[str, Any]]
    ) -> None:
        with get_connection(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO scans (
                    id, target_url, target_hostname, profile, status, is_simulated,
                    started_at, completed_at, duration_seconds, critical_count,
                    high_count, medium_count, low_count, risk_score,
                    total_requests, initiated_by, authorization_confirmed
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan["id"],
                    scan["target_url"],
                    scan["target_hostname"],
                    scan["profile"],
                    scan["status"],
                    1 if scan["is_simulated"] else 0,
                    scan["started_at"],
                    scan["completed_at"],
                    scan["duration_seconds"],
                    scan["critical_count"],
                    scan["high_count"],
                    scan["medium_count"],
                    scan["low_count"],
                    scan["risk_score"],
                    scan["total_requests"],
                    scan["initiated_by"],
                    1 if scan["authorization_confirmed"] else 0,
                ),
            )
            for item in findings:
                conn.execute(
                    """
                    INSERT INTO findings (
                        id, scan_id, title, severity, cwe_id, owasp_category,
                        affected_url, http_method, parameter, description,
                        evidence_snippet, remediation, is_simulated
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        item["id"],
                        item["scan_id"],
                        item["title"],
                        item["severity"],
                        item["cwe_id"],
                        item["owasp_category"],
                        item["affected_url"],
                        item["http_method"],
                        item["parameter"],
                        item["description"],
                        item["evidence_snippet"],
                        item["remediation"],
                        1 if item.get("is_simulated") else 0,
                    ),
                )

    def list_scans(self) -> List[Dict[str, Any]]:
        with get_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT * FROM scans ORDER BY started_at DESC"
            ).fetchall()
            return [dict(r) for r in rows]

    def get_scan(self, scan_id: str) -> Optional[Dict[str, Any]]:
        with get_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM scans WHERE id = ?", (scan_id,)
            ).fetchone()
            return dict(row) if row else None

    def list_findings_for_scan(self, scan_id: str) -> List[Dict[str, Any]]:
        with get_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT * FROM findings WHERE scan_id = ?", (scan_id,)
            ).fetchall()
            return [dict(r) for r in rows]

    def list_all_findings(self) -> List[Dict[str, Any]]:
        with get_connection(self.db_path) as conn:
            rows = conn.execute("SELECT * FROM findings").fetchall()
            return [dict(r) for r in rows]

    def delete_scan(self, scan_id: str) -> bool:
        with get_connection(self.db_path) as conn:
            cursor = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            return cursor.rowcount > 0
