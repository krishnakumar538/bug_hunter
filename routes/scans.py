"""Dashboard, scan submission, live progress, cancellation, and history routes."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from flask import Blueprint, Response, abort, current_app, jsonify, render_template, request
from flask_login import current_user, login_required

from database import models
from database.db import get_db
from extensions import limiter
from modules.discovery import PUBLIC_PLATFORMS
from modules.scope_validator import recheck_authorization_for_scan
from modules.target_guard import BlockedTargetError, parse_and_validate_url
from modules.vulnerability_manager import VALID_SEVERITIES
from scanner.scan_engine import get_planned_checks
from scanner.task_manager import cancel_scan_job

scans_bp = Blueprint("scans", __name__)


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


def _serialize_job(job: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": int(job["id"]),
        "target_url": job["target_url"],
        "mode": job["mode"],
        "status": job["status"],
        "progress": int(job["progress"]),
        "authorization_id": job["authorization_id"],
        "cancel_requested": bool(job.get("cancel_requested", 0)),
        "created_at": job["created_at"],
        "started_at": job["started_at"],
        "finished_at": job["finished_at"],
    }


@scans_bp.get("/dashboard")
@login_required
def dashboard_page() -> str:
    return render_template("dashboard.html", active_nav="dashboard")


@scans_bp.get("/api/dashboard")
@login_required
def api_dashboard() -> tuple[Response, int]:
    conn = get_db()
    uid = current_user.user_id

    total_scans = int(
        conn.execute("SELECT COUNT(*) FROM scan_jobs WHERE user_id = ?", (uid,)).fetchone()[0]
    )
    completed_scans = int(
        conn.execute(
            "SELECT COUNT(*) FROM scan_jobs WHERE user_id = ? AND status = 'completed'",
            (uid,),
        ).fetchone()[0]
    )

    severity_counts = {sev: 0 for sev in VALID_SEVERITIES}
    sev_rows = conn.execute(
        """
        SELECT v.severity, COUNT(*) AS cnt
        FROM vulnerabilities v
        JOIN scan_jobs s ON s.id = v.scan_id
        WHERE s.user_id = ?
        GROUP BY v.severity
        """,
        (uid,),
    ).fetchall()
    for row in sev_rows:
        sev = str(row["severity"])
        if sev in severity_counts:
            severity_counts[sev] = int(row["cnt"])
    total_vulns = sum(severity_counts.values())

    cutoff_day = (datetime.now(timezone.utc) - timedelta(days=13)).date().isoformat()
    trend_rows = conn.execute(
        """
        SELECT substr(v.created_at, 1, 10) AS day, COUNT(*) AS cnt
        FROM vulnerabilities v
        JOIN scan_jobs s ON s.id = v.scan_id
        WHERE s.user_id = ? AND substr(v.created_at, 1, 10) >= ?
        GROUP BY day
        ORDER BY day ASC
        """,
        (uid, cutoff_day),
    ).fetchall()
    findings_over_time = [{"date": str(r["day"]), "count": int(r["cnt"])} for r in trend_rows]

    recent_rows = conn.execute(
        """
        SELECT * FROM scan_jobs
        WHERE user_id = ?
        ORDER BY created_at DESC
        LIMIT 5
        """,
        (uid,),
    ).fetchall()
    active_row = conn.execute(
        """
        SELECT id, progress, status FROM scan_jobs
        WHERE user_id = ? AND status IN ('queued', 'validating', 'running')
        ORDER BY created_at DESC
        LIMIT 1
        """,
        (uid,),
    ).fetchone()
    activity_rows = conn.execute(
        """
        SELECT action, detail, created_at
        FROM activity_logs
        WHERE user_id = ?
        ORDER BY created_at DESC
        LIMIT 8
        """,
        (uid,),
    ).fetchall()

    return (
        jsonify(
            {
                "total_scans": total_scans,
                "completed_scans": completed_scans,
                "total_vulnerabilities": total_vulns,
                "severity_counts": severity_counts,
                "findings_over_time": findings_over_time,
                "recent_scans": [_serialize_job(dict(r)) for r in recent_rows],
                "latest_activity": [dict(r) for r in activity_rows],
                "active_scan": dict(active_row) if active_row is not None else None,
            }
        ),
        200,
    )


@scans_bp.get("/scanner")
@login_required
def scanner_page() -> str:
    conn = get_db()
    auths, _ = models.list_authorizations_for_user(conn, current_user.user_id, page=1, per_page=25)
    recent, _ = models.list_scan_jobs_for_user(conn, current_user.user_id, page=1, per_page=5)
    lab_targets = tuple(current_app.config.get("LAB_TARGETS") or ())
    return render_template(
        "scanner.html",
        authorizations=auths,
        recent_scans=recent,
        public_platforms=PUBLIC_PLATFORMS,
        lab_targets=lab_targets,
        app_env=current_app.config.get("APP_ENV", "production"),
        active_nav="scanner",
    )


@scans_bp.get("/scans/<int:scan_id>")
@login_required
def scan_progress_page(scan_id: int) -> str:
    job = models.get_scan_job_by_id(get_db(), scan_id, user_id=current_user.user_id)
    if job is None:
        abort(404)
    return render_template("scan_progress.html", scan=_serialize_job(job), active_nav="history")


@scans_bp.get("/history")
@login_required
def history_page() -> str:
    status_filter = request.args.get("status", "")
    page = _parse_int_param("page", 1)
    per_page = int(current_app.config.get("PER_PAGE", 25))
    jobs, total = models.list_scan_jobs_for_user(
        get_db(),
        current_user.user_id,
        status=status_filter,
        page=page,
        per_page=per_page,
    )
    return render_template(
        "history.html",
        scans=[_serialize_job(j) for j in jobs],
        total=total,
        page=page,
        status_filter=status_filter,
        active_nav="history",
    )


@scans_bp.post("/api/scans")
@login_required
@limiter.limit("10 per minute")
def api_create_scan() -> tuple[Response, int]:
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return _api_error(400, "VALIDATION_ERROR", "Invalid JSON body.")

    raw_url = str(payload.get("target_url") or "").strip()
    raw_auth_id = payload.get("authorization_id")
    confirm_passive_only = bool(payload.get("confirm_passive_only"))

    try:
        parsed = parse_and_validate_url(raw_url)
    except BlockedTargetError as exc:
        return _api_error(400, exc.code, exc.message)

    conn = get_db()
    auth_id: int | None = None
    mode = "passive_only"

    if raw_auth_id not in (None, ""):
        try:
            auth_id = int(raw_auth_id)
        except (TypeError, ValueError):
            return _api_error(400, "VALIDATION_ERROR", "Invalid authorization ID.")

        auth_record = models.get_authorization_by_id(
            conn,
            auth_id,
            user_id=current_user.user_id,
        )
        if auth_record is None:
            return _api_error(404, "NOT_FOUND", "Authorization record not found.")

        if str(auth_record["target_url"]).rstrip("/") != parsed.url.rstrip("/"):
            return _api_error(
                403,
                "TARGET_MISMATCH",
                "Target URL does not match the selected authorization record.",
            )

        program = models.get_program_by_id(conn, int(auth_record["program_id"]))
        scopes = models.get_program_scopes(conn, int(auth_record["program_id"])) if program else []
        verdict = recheck_authorization_for_scan(auth_record, program, scopes)

        if verdict.status == "verified":
            mode = "authorized_active"
        elif verdict.status == "passive_only" and confirm_passive_only:
            mode = "passive_only"
        else:
            return _api_error(403, verdict.code, verdict.message)
    else:
        if not confirm_passive_only:
            return _api_error(
                403,
                "AUTHORIZATION_REQUIRED",
                "A URL alone is not authorization. Verify target scope first or confirm passive-only checks.",
            )
        mode = "passive_only"

    scan_id = models.create_scan_job(
        conn,
        user_id=current_user.user_id,
        authorization_id=auth_id,
        target_url=parsed.url,
        mode=mode,
        status="queued",
    )
    models.log_activity(
        conn,
        user_id=current_user.user_id,
        action="scan.create",
        detail=f"scan_id={scan_id} mode={mode} target={parsed.url}",
        ip=(request.remote_addr or "").strip(),
    )
    return (
        jsonify(
            {
                "scan_id": scan_id,
                "status": "queued",
                "mode": mode,
                "target_url": parsed.url,
                "planned_checks": get_planned_checks(mode),
            }
        ),
        202,
    )


@scans_bp.get("/api/scans")
@login_required
def api_list_scans() -> tuple[Response, int]:
    status_filter = request.args.get("status", "")
    page = _parse_int_param("page", 1)
    per_page = int(current_app.config.get("PER_PAGE", 25))
    jobs, total = models.list_scan_jobs_for_user(
        get_db(),
        current_user.user_id,
        status=status_filter,
        page=page,
        per_page=per_page,
    )
    return (
        jsonify(
            {
                "items": [_serialize_job(j) for j in jobs],
                "total": total,
                "page": page,
                "per_page": per_page,
                "has_next": (page * per_page) < total,
            }
        ),
        200,
    )


@scans_bp.get("/api/scans/<int:scan_id>")
@login_required
def api_get_scan(scan_id: int) -> tuple[Response, int]:
    conn = get_db()
    job = models.get_scan_job_by_id(conn, scan_id, user_id=current_user.user_id)
    if job is None:
        return _api_error(404, "NOT_FOUND", "Scan not found.")

    results = models.list_scan_results_for_scan(conn, scan_id)
    _, findings_total = models.list_vulnerabilities_for_scan(
        conn,
        scan_id,
        user_id=current_user.user_id,
        page=1,
        per_page=1,
    )
    data = _serialize_job(job)
    data["results"] = results
    data["findings_count"] = findings_total
    return jsonify(data), 200


@scans_bp.post("/api/scans/<int:scan_id>/cancel")
@login_required
def api_cancel_scan(scan_id: int) -> tuple[Response, int]:
    conn = get_db()
    updated = cancel_scan_job(conn, scan_id, user_id=current_user.user_id)
    if updated is None:
        return _api_error(404, "NOT_FOUND", "Scan not found.")

    models.log_activity(
        conn,
        user_id=current_user.user_id,
        action="scan.cancel",
        detail=f"scan_id={scan_id} status={updated['status']}",
        ip=(request.remote_addr or "").strip(),
    )
    return jsonify(_serialize_job(updated)), 200
