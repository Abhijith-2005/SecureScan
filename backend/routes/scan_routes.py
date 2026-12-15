import uuid
from datetime import datetime, timezone
from flask import Blueprint, current_app, g, jsonify, request
from backend.repositories import SecurityRepository
from backend.services.auth_service import require_auth
from backend.services.target_guard import validate_public_target_url
from backend.services.zap_service import ZapScannerService, ZapServiceError

scan_bp = Blueprint("scans", __name__, url_prefix="/api")


def _serialize_scan(row: dict) -> dict:
    return {
        "id": row["id"],
        "targetUrl": row["target_url"],
        "targetHostname": row["target_hostname"],
        "profile": row["profile"],
        "status": row["status"],
        "isSimulated": bool(row["is_simulated"]),
        "startedAt": row["started_at"],
        "completedAt": row["completed_at"],
        "durationSeconds": row["duration_seconds"],
        "summaryCounts": {
            "critical": row["critical_count"],
            "high": row["high_count"],
            "medium": row["medium_count"],
            "low": row["low_count"],
        },
        "riskScore": row["risk_score"],
        "totalRequestsSimulated": row["total_requests"],
        "initiatedBy": row["initiated_by"],
        "authorizationConfirmed": bool(row["authorization_confirmed"]),
    }


def _serialize_finding(row: dict) -> dict:
    return {
        "id": row["id"],
        "scanId": row["scan_id"],
        "title": row["title"],
        "severity": row["severity"],
        "cweId": row["cwe_id"],
        "owaspCategory": row["owasp_category"],
        "affectedUrl": row["affected_url"],
        "httpMethod": row["http_method"],
        "parameter": row["parameter"],
        "description": row["description"],
        "evidenceSnippet": row["evidence_snippet"],
        "remediation": row["remediation"],
        "isSimulated": bool(row["is_simulated"]),
    }


@scan_bp.get("/targets")
@require_auth
def list_targets():
    repo = SecurityRepository(current_app.config["SQLITE_DB_PATH"])
    rows = repo.list_authorized_targets()
    return jsonify(
        [
            {
                "id": r["id"],
                "url": r["url"],
                "hostname": r["hostname"],
                "label": r["label"],
                "verificationMethod": r["verification_method"],
                "authorizedBy": r["authorized_by"],
                "verifiedAt": r["verified_at"],
            }
            for r in rows
        ]
    )


@scan_bp.post("/targets")
@require_auth
def authorize_target():
    body = request.get_json(silent=True) or {}
    raw_url = str(body.get("url", ""))
    label = str(body.get("label", "")).strip()
    attested = bool(body.get("ownershipAttested", False))

    if not attested:
        return jsonify({"error": "Written testing authorization must be attested."}), 400

    check = validate_public_target_url(raw_url)
    if not check.valid or not check.normalized_url or not check.hostname:
        return jsonify({"error": check.reason}), 400

    repo = SecurityRepository(current_app.config["SQLITE_DB_PATH"])
    existing = repo.get_authorized_target_by_hostname(check.hostname)
    if existing:
        return jsonify(existing), 200

    user = repo.get_user_by_id(g.current_user_id)
    target = {
        "id": f"tgt_{uuid.uuid4().hex[:10]}",
        "url": check.normalized_url,
        "hostname": check.hostname,
        "label": label or check.hostname,
        "verification_method": "signed_attestation",
        "authorized_by": user["full_name"] if user else g.current_user_email,
        "verified_at": datetime.now(timezone.utc).isoformat(),
    }
    repo.add_authorized_target(target)
    return jsonify(target), 201


@scan_bp.get("/scans")
@require_auth
def list_scans():
    repo = SecurityRepository(current_app.config["SQLITE_DB_PATH"])
    return jsonify([_serialize_scan(s) for s in repo.list_scans()])


@scan_bp.post("/scans")
@require_auth
def run_zap_scan():
    body = request.get_json(silent=True) or {}
    raw_url = str(body.get("targetUrl", ""))
    profile = str(body.get("profile", "baseline"))
    auth_confirmed = bool(body.get("authorizationConfirmed", False))

    check = validate_public_target_url(raw_url)
    if not check.valid or not check.normalized_url or not check.hostname:
        return jsonify({"error": check.reason}), 400

    repo = SecurityRepository(current_app.config["SQLITE_DB_PATH"])
    allowlisted = repo.get_authorized_target_by_hostname(check.hostname)
    if not allowlisted or not auth_confirmed:
        return (
            jsonify(
                {
                    "error": "Target is not authorized or authorization confirmation was omitted."
                }
            ),
            403,
        )

    scan_id = f"SCAN-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:4].upper()}"
    started_at = datetime.now(timezone.utc).isoformat()

    try:
        zap_service = ZapScannerService(
            base_url=current_app.config["ZAP_BASE_URL"],
            api_key=current_app.config["ZAP_API_KEY"],
            timeout_seconds=current_app.config["ZAP_TIMEOUT_SECONDS"],
        )
        zap_result = zap_service.run_assessment(
            target_url=check.normalized_url,
            profile=profile,
            scan_id=scan_id,
        )
    except ZapServiceError as exc:
        return jsonify({"error": str(exc)}), 503

    completed_at = datetime.now(timezone.utc).isoformat()
    user = repo.get_user_by_id(g.current_user_id)
    counts = zap_result["summary_counts"]

    scan_record = {
        "id": scan_id,
        "target_url": check.normalized_url,
        "target_hostname": check.hostname,
        "profile": profile,
        "status": "completed",
        "is_simulated": False,
        "started_at": started_at,
        "completed_at": completed_at,
        "duration_seconds": zap_result["duration_seconds"],
        "critical_count": counts["critical"],
        "high_count": counts["high"],
        "medium_count": counts["medium"],
        "low_count": counts["low"],
        "risk_score": zap_result["risk_score"],
        "total_requests": zap_result["total_requests"],
        "initiated_by": user["full_name"] if user else g.current_user_email,
        "authorization_confirmed": True,
    }

    repo.save_scan_and_findings(scan_record, zap_result["findings"])
    return (
        jsonify(
            {
                "scan": _serialize_scan(scan_record),
                "findings": [
                    _serialize_finding(f) for f in zap_result["findings"]
                ],
            }
        ),
        201,
    )


@scan_bp.get("/scans/<scan_id>/findings")
@require_auth
def get_scan_findings(scan_id: str):
    repo = SecurityRepository(current_app.config["SQLITE_DB_PATH"])
    return jsonify(
        [_serialize_finding(f) for f in repo.list_findings_for_scan(scan_id)]
    )


@scan_bp.get("/findings")
@require_auth
def get_all_findings():
    repo = SecurityRepository(current_app.config["SQLITE_DB_PATH"])
    return jsonify([_serialize_finding(f) for f in repo.list_all_findings()])


@scan_bp.delete("/scans/<scan_id>")
@require_auth
def delete_scan(scan_id: str):
    repo = SecurityRepository(current_app.config["SQLITE_DB_PATH"])
    deleted = repo.delete_scan(scan_id)
    if not deleted:
        return jsonify({"error": "Scan record not found."}), 404
    return jsonify({"deleted": True}), 200
