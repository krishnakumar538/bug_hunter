cat > routes/programs.py <<'EOF'
"""Program discovery HTML pages, APIs, and admin verified-program import."""

from __future__ import annotations

from typing import Any

from flask import Blueprint, Response, abort, current_app, jsonify, render_template, request
from flask_login import current_user, login_required

from database import models
from database.db import get_db
from modules.discovery import PUBLIC_PLATFORMS, compute_policy_hash, is_verification_stale, normalize_platform_key, refresh_programs
from modules.target_guard import BlockedTargetError, parse_and_validate_url
from routes.auth import admin_required

programs_bp = Blueprint("programs", __name__)


def _api_error(status: int, code: str, message: str) -> tuple[Response, int]:
    return jsonify({"error": {"code": code, "message": message}}), status


def _parse_bool_param(name: str) -> bool:
    return (request.args.get(name) or "").strip().lower() in {"1", "true", "yes"}


def _parse_int_param(name: str, default: int, minimum: int = 1) -> int:
    raw = request.args.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return max(minimum, int(raw))
    except ValueError:
        return default


def _parse_scope_lines(raw_text: str, *, is_excluded: bool) -> list[dict[str, Any]]:
    scopes: list[dict[str, Any]] = []
    for line in (raw_text or "").splitlines():
        pat = line.strip()
        if not pat:
            continue
        low = pat.lower()
        scope_type = "url" if low.startswith(("http://", "https://")) else "path" if pat.startswith("/") else "wildcard" if pat.startswith("*.") else "domain"
        scopes.append({"pattern": pat, "scope_type": scope_type, "is_excluded": is_excluded})
    return scopes


def _serialize_program(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": int(row["id"]), "name": row["name"], "platform": row["platform"],
        "program_url": row["program_url"], "policy_url": row["policy_url"],
        "rate_limit": float(row["rate_limit"]), "restrictions": row["restrictions"],
        "automation_allowed": bool(row["automation_allowed"]), "policy_hash": row["policy_hash"],
        "verified_at": row["verified_at"], "is_stale": is_verification_stale(row.get("verified_at")),
        "scope_count": int(row.get("scope_count", 0)), "has_wildcard": bool(row.get("has_wildcard", False)),
        "is_sample": row["platform"] == "sample",
    }


@programs_bp.get("/programs")
@login_required
def programs_page() -> str:
    return render_template("programs.html", is_admin=getattr(current_user, "is_admin", False), public_platforms=PUBLIC_PLATFORMS, active_nav="programs")


@programs_bp.get("/programs/<int:program_id>")
@login_required
def program_details_page(program_id: int) -> str:
    conn = get_db()
    program = models.get_program_by_id(conn, program_id)
    if program is None:
        abort(404)
    scopes = models.get_program_scopes(conn, program_id)
    return render_template(
        "program_details.html", program=_serialize_program(program),
        in_scope=[s for s in scopes if not s["is_excluded"]],
        out_of_scope=[s for s in scopes if s["is_excluded"]],
        active_nav="programs",
    )


@programs_bp.get("/api/programs")
@login_required
def api_list_programs() -> tuple[Response, int]:
    page = _parse_int_param("page", 1)
    per_page = int(current_app.config.get("PER_PAGE", 25))
    rows, total = models.list_programs(
        get_db(), search=request.args.get("search", ""), platform=request.args.get("platform", ""),
        wildcard_only=_parse_bool_param("wildcard"), stale_only=_parse_bool_param("stale"), page=page, per_page=per_page,
    )
    return jsonify({"items": [_serialize_program(r) for r in rows], "total": total, "page": page, "per_page": per_page, "has_next": (page * per_page) < total}), 200


@programs_bp.get("/api/programs/<int:program_id>")
@login_required
def api_get_program(program_id: int) -> tuple[Response, int]:
    conn = get_db()
    program = models.get_program_by_id(conn, program_id)
    if program is None:
        return _api_error(404, "NOT_FOUND", "Program not found.")
    scopes = models.get_program_scopes(conn, program_id)
    data = _serialize_program(program)
    data["in_scope"] = [s for s in scopes if not s["is_excluded"]]
    data["out_of_scope"] = [s for s in scopes if s["is_excluded"]]
    return jsonify(data), 200


@programs_bp.post("/api/programs/refresh")
@admin_required
def api_refresh_programs() -> tuple[Response, int]:
    conn = get_db()
    result = refresh_programs(conn, current_app.config)
    models.log_activity(conn, user_id=current_user.user_id, action="programs.refresh", detail=f"upserted={result['programs_upserted']} errors={len(result['errors'])}", ip=(request.remote_addr or "").strip())
    return jsonify(result), 200


@programs_bp.post("/api/admin/programs")
@admin_required
def api_admin_add_program() -> tuple[Response, int]:
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return _api_error(400, "VALIDATION_ERROR", "Invalid JSON body.")
    name = str(payload.get("name") or "").strip()
    platform_key = normalize_platform_key(str(payload.get("platform") or ""))
    if len(name) < 2 or len(name) > 120:
        return _api_error(400, "VALIDATION_ERROR", "Program name must be 2-120 characters.")
    if not platform_key:
        return _api_error(400, "INVALID_PLATFORM", "Select HackerOne, Bugcrowd, Intigriti, or Google Bug Hunters.")
    try:
        program_url = parse_and_validate_url(str(payload.get("program_url") or "")).url
        policy_url = parse_and_validate_url(str(payload.get("policy_url") or "")).url
    except BlockedTargetError as exc:
        return _api_error(400, exc.code, exc.message)
    try:
        rate_limit = float(payload.get("rate_limit", 1.0))
    except (TypeError, ValueError):
        return _api_error(400, "VALIDATION_ERROR", "Rate limit must be a number.")
    if not (0.1 <= rate_limit <= 5.0):
        return _api_error(400, "VALIDATION_ERROR", "Rate limit must be between 0.1 and 5.0 req/s.")
    policy_text = str(payload.get("policy_text") or "").strip()
    if len(policy_text) < 10:
        return _api_error(400, "VALIDATION_ERROR", "Paste a policy summary (min 10 chars) to compute its hash.")
    in_scope = _parse_scope_lines(str(payload.get("in_scope_patterns") or ""), is_excluded=False)
    excluded = _parse_scope_lines(str(payload.get("excluded_patterns") or ""), is_excluded=True)
    if not in_scope:
        return _api_error(400, "VALIDATION_ERROR", "Provide at least one in-scope entry.")
    conn = get_db()
    pid = models.upsert_program(
        conn, name=name, platform=platform_key, program_url=program_url, policy_url=policy_url,
        rate_limit=rate_limit, restrictions=str(payload.get("restrictions") or "").strip()[:1000],
        automation_allowed=bool(payload.get("automation_allowed", False)),
        policy_hash=compute_policy_hash(policy_text), verified_at=models.utc_now_iso(),
    )
    models.replace_program_scopes(conn, pid, [*in_scope, *excluded])
    models.log_activity(conn, user_id=current_user.user_id, action="programs.admin_add", detail=f"program_id={pid} platform={platform_key}", ip=(request.remote_addr or "").strip())
    data = _serialize_program(models.get_program_by_id(conn, pid))  # type: ignore[arg-type]
    data["in_scope"], data["out_of_scope"] = in_scope, excluded
    return jsonify(data), 201
EOF
