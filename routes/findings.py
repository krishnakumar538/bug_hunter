cat > routes/findings.py <<'EOF'
"""Vulnerability findings HTML pages and ownership-checked REST APIs (M14-M17)."""

from __future__ import annotations

import os

from flask import Blueprint, Response, abort, current_app, jsonify, render_template, request
from flask_login import current_user, login_required

from database import models
from database.db import get_db
from extensions import limiter
from modules.ai_analyzer import AiUnavailableError, explain_finding
from modules.vulnerability_manager import VALID_SEVERITIES, VALID_STATUSES, VALID_TYPES, change_validation_status, get_severity_breakdown

findings_bp = Blueprint("findings", __name__)


def _api_error(status: int, code: str, message: str) -> tuple[Response, int]:
    return jsonify({"error": {"code": code, "message": message}}), status


def _parse_int_param(name: str, default: int, minimum: int = 1) -> int:
    raw = request.args.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return max(minimum, int(raw))
    except ValueError:
        return default


@findings_bp.get("/vulnerabilities")
@login_required
def vulnerabilities_page() -> str:
    conn, uid = get_db(), current_user.user_id
    scan_id = request.args.get("scan_id", type=int)
    severity, vuln_type = request.args.get("severity", "").strip(), request.args.get("type", "").strip()
    page, per_page = _parse_int_param("page", 1), int(current_app.config.get("PER_PAGE", 25))
    clauses, params = ["s.user_id = ?"], [uid]
    if scan_id is not None:
        clauses.append("v.scan_id = ?")
        params.append(scan_id)
    if severity in VALID_SEVERITIES:
        clauses.append("v.severity = ?")
        params.append(severity)
    if vuln_type in VALID_TYPES:
        clauses.append("v.type = ?")
        params.append(vuln_type)
    where_sql = f"WHERE {' AND '.join(clauses)}"
    total = int(conn.execute(f"SELECT COUNT(*) FROM vulnerabilities v JOIN scan_jobs s ON s.id = v.scan_id {where_sql}", params).fetchone()[0])
    rows = conn.execute(
        f"SELECT v.* FROM vulnerabilities v JOIN scan_jobs s ON s.id = v.scan_id {where_sql} ORDER BY CASE v.severity WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 WHEN 'Low' THEN 4 ELSE 5 END ASC, v.id DESC LIMIT ? OFFSET ?",
        [*params, per_page, (page - 1) * per_page],
    ).fetchall()
    return render_template("vulnerabilities.html", findings=[dict(r) for r in rows], total=total, page=page, per_page=per_page, has_next=(page * per_page) < total, selected_scan_id=scan_id, selected_severity=severity, selected_type=vuln_type, severities=VALID_SEVERITIES, types=VALID_TYPES, active_nav="vulnerabilities")


@findings_bp.get("/vulnerabilities/<int:finding_id>")
@login_required
def vulnerability_details_page(finding_id: int) -> str:
    finding = models.get_vulnerability_by_id(get_db(), finding_id, user_id=current_user.user_id)
    if finding is None:
        abort(404)
    return render_template("vulnerability_details.html", finding=finding, statuses=VALID_STATUSES, ai_enabled=bool(current_app.config.get("AI_ENABLED")), active_nav="vulnerabilities")


@findings_bp.get("/api/scans/<int:scan_id>/findings")
@login_required
def api_scan_findings(scan_id: int) -> tuple[Response, int]:
    conn = get_db()
    if models.get_scan_job_by_id(conn, scan_id, user_id=current_user.user_id) is None:
        return _api_error(404, "NOT_FOUND", "Scan not found.")
    page, per_page = _parse_int_param("page", 1), int(current_app.config.get("PER_PAGE", 25))
    items, total = models.list_vulnerabilities_for_scan(conn, scan_id, user_id=current_user.user_id, severity=request.args.get("severity", ""), vuln_type=request.args.get("type", ""), page=page, per_page=per_page)
    return jsonify({"scan_id": scan_id, "items": items, "total": total, "page": page, "per_page": per_page, "has_next": (page * per_page) < total, "severity_counts": get_severity_breakdown(conn, scan_id, user_id=current_user.user_id)}), 200


@findings_bp.get("/api/findings/<int:finding_id>")
@login_required
def api_get_finding(finding_id: int) -> tuple[Response, int]:
    finding = models.get_vulnerability_by_id(get_db(), finding_id, user_id=current_user.user_id)
    return (jsonify(finding), 200) if finding else _api_error(404, "NOT_FOUND", "Finding not found.")


@findings_bp.patch("/api/findings/<int:finding_id>/status")
@login_required
def api_update_finding_status(finding_id: int) -> tuple[Response, int]:
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return _api_error(400, "VALIDATION_ERROR", "Invalid JSON body.")
    conn = get_db()
    if models.get_vulnerability_by_id(conn, finding_id, user_id=current_user.user_id) is None:
        return _api_error(404, "NOT_FOUND", "Finding not found.")
    new_status, note = str(payload.get("validation_status") or "").strip(), str(payload.get("validation_note") or "").strip()
    try:
        updated = change_validation_status(conn, finding_id, user_id=current_user.user_id, new_status=new_status, validation_note=note, actor_is_ai=False)
    except ValueError as exc:
        return _api_error(400, "VALIDATION_ERROR", str(exc))
    if not updated:
        return _api_error(404, "NOT_FOUND", "Finding not found.")
    models.log_activity(conn, user_id=current_user.user_id, action="finding.status_update", detail=f"finding_id={finding_id} status={new_status}", ip=(request.remote_addr or "").strip())
    return jsonify(models.get_vulnerability_by_id(conn, finding_id, user_id=current_user.user_id)), 200


@findings_bp.post("/api/findings/<int:finding_id>/explain")
@login_required
@limiter.limit("10 per minute")
def api_explain_finding(finding_id: int) -> tuple[Response, int]:
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or not payload.get("confirm_send"):
        return _api_error(400, "CONSENT_REQUIRED", "Confirm minimal redacted data may be sent to the AI provider.")
    conn = get_db()
    finding = models.get_vulnerability_by_id(conn, finding_id, user_id=current_user.user_id)
    if finding is None:
        return _api_error(404, "NOT_FOUND", "Finding not found.")
    cfg = current_app.config
    if not cfg.get("AI_ENABLED"):
        return _api_error(403, "AI_DISABLED", "AI assistant is disabled by configuration.")
    try:
        result = explain_finding(finding, ai_enabled=bool(cfg.get("AI_ENABLED")), api_key=str(cfg.get("AI_API_KEY") or ""), api_url=str(cfg.get("AI_API_URL") or os.getenv("AI_API_URL") or ""), model=str(cfg.get("AI_MODEL") or os.getenv("AI_MODEL") or ""), timeout=float(cfg.get("HTTP_TIMEOUT_SECONDS", 15)))
    except AiUnavailableError as exc:
        return _api_error(503, "AI_UNAVAILABLE", str(exc))
    models.log_activity(conn, user_id=current_user.user_id, action="finding.ai_explain", detail=f"finding_id={finding_id}", ip=(request.remote_addr or "").strip())
    return jsonify(result), 200
EOF
