cat > routes/reports.py <<'EOF'
"""PDF report generation, listing, and ownership-checked download routes (M16)."""

from __future__ import annotations

from pathlib import Path

from flask import Blueprint, Response, current_app, jsonify, render_template, request, send_file
from flask_login import current_user, login_required

from database import models
from database.db import get_db
from reports.report_generator import generate_pdf_report

reports_bp = Blueprint("reports", __name__)


def _api_error(status: int, code: str, message: str) -> tuple[Response, int]:
    return jsonify({"error": {"code": code, "message": message}}), status


@reports_bp.get("/reports")
@login_required
def reports_page() -> str:
    conn = get_db()
    reports_list, total = models.list_reports_for_user(conn, current_user.user_id, page=1, per_page=25)
    scans_list, _ = models.list_scan_jobs_for_user(conn, current_user.user_id, page=1, per_page=25)
    return render_template("reports.html", reports=reports_list, scans=scans_list, total=total, active_nav="reports")


@reports_bp.post("/api/scans/<int:scan_id>/report")
@login_required
def api_generate_report(scan_id: int) -> tuple[Response, int]:
    conn = get_db()
    scan = models.get_scan_job_by_id(conn, scan_id, user_id=current_user.user_id)
    if scan is None:
        return _api_error(404, "NOT_FOUND", "Scan not found.")
    auth_record = models.get_authorization_by_id(conn, int(scan["authorization_id"]), user_id=current_user.user_id) if scan.get("authorization_id") is not None else None
    program = models.get_program_by_id(conn, int(auth_record["program_id"])) if auth_record is not None else None
    all_findings, page = [], 1
    while True:
        batch, total = models.list_vulnerabilities_for_scan(conn, scan_id, user_id=current_user.user_id, page=page, per_page=100)
        all_findings.extend(batch)
        if page * 100 >= total or not batch:
            break
        page += 1
    output_path, sha256 = generate_pdf_report(
        reports_dir=current_app.config["REPORTS_DIR"], scan=scan, auth_record=auth_record,
        program=program, scan_results=models.list_scan_results_for_scan(conn, scan_id), findings=all_findings,
    )
    report_id = models.create_report(conn, scan_id=scan_id, file_path=output_path.name, sha256=sha256)
    models.log_activity(conn, user_id=current_user.user_id, action="report.generate", detail=f"report_id={report_id} scan_id={scan_id}", ip=(request.remote_addr or "").strip())
    return jsonify({"report_id": report_id, "scan_id": scan_id, "sha256": sha256, "download_url": f"/api/reports/{report_id}/download"}), 201


@reports_bp.get("/api/reports")
@login_required
def api_list_reports() -> tuple[Response, int]:
    page, per_page = max(1, request.args.get("page", default=1, type=int)), int(current_app.config.get("PER_PAGE", 25))
    items, total = models.list_reports_for_user(get_db(), current_user.user_id, page=page, per_page=per_page)
    return jsonify({
        "items": [{"id": int(r["id"]), "scan_id": int(r["scan_id"]), "target_url": r["target_url"], "scan_status": r["scan_status"], "sha256": r["sha256"], "created_at": r["created_at"], "download_url": f"/api/reports/{r['id']}/download"} for r in items],
        "total": total, "page": page, "per_page": per_page, "has_next": (page * per_page) < total,
    }), 200


@reports_bp.get("/api/reports/<int:report_id>/download")
@login_required
def api_download_report(report_id: int) -> Response | tuple[Response, int]:
    report = models.get_report_by_id(get_db(), report_id, user_id=current_user.user_id)
    if report is None:
        return _api_error(404, "NOT_FOUND", "Report not found.")
    base_dir = Path(current_app.config["REPORTS_DIR"]).resolve()
    resolved = (base_dir / Path(str(report["file_path"])).name).resolve()
    if not resolved.is_relative_to(base_dir) or not resolved.is_file():
        return _api_error(404, "FILE_MISSING", "Report file is unavailable.")
    response = send_file(resolved, mimetype="application/pdf", as_attachment=True, download_name=f"bughunter_report_{report['scan_id']}.pdf")
    response.headers["X-Report-SHA256"] = str(report["sha256"])
    return response
EOF
