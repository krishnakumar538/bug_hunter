cat > routes/authorization.py <<'EOF'
"""Target authorization page and verification APIs (including Public Mode)."""

from __future__ import annotations

from typing import Any

from flask import Blueprint, Response, jsonify, render_template, request
from flask_login import current_user, login_required

from database import models
from database.db import get_db
from modules.discovery import PUBLIC_PLATFORMS, normalize_platform_key
from modules.scope_validator import GateCheckpoint, ScopeVerdict, default_expiry_iso, evaluate_target
from modules.target_guard import BlockedTargetError, parse_and_validate_url

authorization_bp = Blueprint("authorization", __name__)
_OUT_OF_SCOPE_CODES = frozenset({"OUT_OF_SCOPE", "EXCLUDED_SCOPE"})


def _display_status(verdict: ScopeVerdict) -> str:
    if verdict.status == "verified":
        return "Verified"
    if verdict.status == "passive_only":
        return "Passive Only"
    return "Out of Scope" if verdict.code in _OUT_OF_SCOPE_CODES else "Blocked"


def _verdict_rank(v: ScopeVerdict) -> int:
    return 4 if v.status == "verified" else 3 if v.status == "passive_only" else 2 if v.code == "EXCLUDED_SCOPE" else 1 if v.code == "OUT_OF_SCOPE" else 0


@authorization_bp.get("/authorization")
@login_required
def authorization_page() -> str:
    conn = get_db()
    programs, _ = models.list_programs(conn, page=1, per_page=100)
    history, _ = models.list_authorizations_for_user(conn, current_user.user_id, page=1, per_page=25)
    return render_template("authorization.html", programs=programs, history=history, selected_program_id=request.args.get("program_id", ""), active_nav="authorization")


@authorization_bp.post("/api/authorizations/verify")
@login_required
def api_verify_authorization() -> tuple[Response, int]:
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": {"code": "VALIDATION_ERROR", "message": "Invalid JSON body."}}), 400
    target_url = str(payload.get("target_url") or "").strip()
    policy_accepted = bool(payload.get("policy_accepted"))
    raw_pid = payload.get("program_id")
    conn = get_db()
    program, scopes = None, []
    if raw_pid not in (None, ""):
        try:
            pid = int(raw_pid)
        except (TypeError, ValueError):
            return jsonify({"error": {"code": "VALIDATION_ERROR", "message": "Invalid program ID."}}), 400
        program = models.get_program_by_id(conn, pid)
        if program is None:
            return jsonify({"error": {"code": "NOT_FOUND", "message": "Program not found."}}), 404
        scopes = models.get_program_scopes(conn, pid)
    verdict = evaluate_target(target_url, program, scopes, policy_accepted=policy_accepted)
    auth_id = None
    if program is not None and verdict.target_url:
        auth_id = models.create_authorization_record(
            conn, user_id=current_user.user_id, program_id=int(program["id"]),
            target_url=verdict.target_url, matched_scope_id=verdict.matched_scope_id,
            status=verdict.status, policy_hash=verdict.policy_hash, expires_at=default_expiry_iso(),
        )
    models.log_activity(conn, user_id=current_user.user_id, action="authorization.verify", detail=f"status={verdict.status} code={verdict.code} target={verdict.target_url}", ip=(request.remote_addr or "").strip())
    result = verdict.to_dict()
    result["display_status"], result["authorization_id"] = _display_status(verdict), auth_id
    return jsonify(result), 200


@authorization_bp.post("/api/authorizations/verify-public")
@login_required
def api_verify_public_mode() -> tuple[Response, int]:
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": {"code": "VALIDATION_ERROR", "message": "Invalid JSON body."}}), 400
    platform_key = normalize_platform_key(str(payload.get("platform") or ""))
    if not platform_key:
        return jsonify({"error": {"code": "INVALID_PLATFORM", "message": "Select HackerOne, Bugcrowd, Intigriti, or Google Bug Hunters."}}), 400
    platform_meta = next(p for p in PUBLIC_PLATFORMS if p["key"] == platform_key)
    raw_url = str(payload.get("target_url") or "").strip()
    policy_accepted = bool(payload.get("policy_accepted"))
    try:
        parsed = parse_and_validate_url(raw_url)
    except BlockedTargetError as exc:
        verdict = ScopeVerdict("blocked", "blocked", raw_url, exc.code, exc.message, checkpoints=(
            GateCheckpoint("url_valid", "URL valid", "failed", exc.message),
            GateCheckpoint("policy_retrieved", "Policy retrieved", "waiting", "Skipped"),
            GateCheckpoint("in_scope", "In scope", "waiting", "Skipped"),
            GateCheckpoint("tests_permitted", "Tests permitted", "waiting", "Skipped"),
        ))
        out = verdict.to_dict()
        out.update({"display_status": "Blocked", "platform": platform_meta["label"], "platform_key": platform_key, "authorization_id": None, "program_name": "", "policy_url": platform_meta["directory_url"]})
        return jsonify(out), 200

    conn = get_db()
    rows, _ = models.list_programs(conn, platform=platform_key, page=1, per_page=100)
    if not rows:
        verdict = ScopeVerdict("blocked", "blocked", parsed.url, "NO_PROGRAM_FOR_PLATFORM", f"No verified {platform_meta['label']} program scopes loaded yet.", checkpoints=(
            GateCheckpoint("url_valid", "URL valid", "passed", f"Normalized: {parsed.url}"),
            GateCheckpoint("policy_retrieved", "Policy retrieved", "failed", f"No synced policy for {platform_meta['label']}."),
            GateCheckpoint("in_scope", "In scope", "waiting", "Cannot verify without policy."),
            GateCheckpoint("tests_permitted", "Tests permitted", "failed", "Default is deny."),
        ))
        models.log_activity(conn, user_id=current_user.user_id, action="authorization.verify_public", detail=f"platform={platform_key} code=NO_PROGRAM_FOR_PLATFORM", ip=(request.remote_addr or "").strip())
        out = verdict.to_dict()
        out.update({"display_status": "Blocked", "platform": platform_meta["label"], "platform_key": platform_key, "authorization_id": None, "program_name": "", "policy_url": platform_meta["directory_url"]})
        return jsonify(out), 200

    best_program: dict[str, Any] | None = None
    best_verdict: ScopeVerdict | None = None
    for prog in rows:
        candidate = evaluate_target(parsed.url, prog, models.get_program_scopes(conn, int(prog["id"])), policy_accepted=policy_accepted)
        if best_verdict is None or _verdict_rank(candidate) > _verdict_rank(best_verdict):
            best_verdict, best_program = candidate, prog
        if candidate.status == "verified":
            break
    assert best_verdict is not None and best_program is not None
    db_status = best_verdict.status if best_verdict.status in {"verified", "passive_only", "blocked"} else "blocked"
    auth_id = models.create_authorization_record(
        conn, user_id=current_user.user_id, program_id=int(best_program["id"]),
        target_url=best_verdict.target_url, matched_scope_id=best_verdict.matched_scope_id,
        status=db_status, policy_hash=best_verdict.policy_hash, expires_at=default_expiry_iso(),
    )
    display = _display_status(best_verdict)
    models.log_activity(conn, user_id=current_user.user_id, action="authorization.verify_public", detail=f"platform={platform_key} display={display} target={best_verdict.target_url}", ip=(request.remote_addr or "").strip())
    out = best_verdict.to_dict()
    out.update({"display_status": display, "platform": platform_meta["label"], "platform_key": platform_key, "authorization_id": auth_id, "program_name": best_program["name"], "policy_url": best_program["policy_url"]})
    return jsonify(out), 200
EOF
