cat > routes/settings.py <<'EOF'
"""User settings, password change, integration status, and admin tabs (M15)."""

from __future__ import annotations

from flask import Blueprint, Response, current_app, jsonify, render_template, request
from flask_login import current_user, login_required
from werkzeug.security import check_password_hash, generate_password_hash

from config import get_integration_status
from database import models
from database.db import get_db
from routes.auth import admin_required, validate_password
from scanner.zap_integration import ZapClient

settings_bp = Blueprint("settings", __name__)


def _api_error(status: int, code: str, message: str) -> tuple[Response, int]:
    return jsonify({"error": {"code": code, "message": message}}), status


@settings_bp.get("/settings")
@login_required
def settings_page() -> str:
    return render_template("settings.html", is_admin=getattr(current_user, "is_admin", False), ai_enabled=bool(current_app.config.get("AI_ENABLED")), active_nav="settings")


@settings_bp.get("/api/settings")
@login_required
def api_get_settings() -> tuple[Response, int]:
    cfg = current_app.config
    zap_status = ZapClient(str(cfg.get("ZAP_URL") or ""), str(cfg.get("ZAP_API_KEY") or ""), 3.0).check_health()
    return jsonify({
        "profile": {"id": current_user.user_id, "name": current_user.name, "email": current_user.email, "role": current_user.role, "created_at": current_user.created_at},
        "scanner": {"default_rate_limit_rps": float(cfg.get("DEFAULT_RATE_LIMIT_RPS", 1.0)), "http_timeout_seconds": int(cfg.get("HTTP_TIMEOUT_SECONDS", 10)), "max_response_bytes": int(cfg.get("MAX_RESPONSE_BYTES", 2_097_152))},
        "ai": {"enabled": bool(cfg.get("AI_ENABLED")), "api_key_status": "Configured" if cfg.get("AI_API_KEY") else "Missing"},
        "integrations": get_integration_status(cfg),
        "zap_health": zap_status,
    }), 200


@settings_bp.patch("/api/settings")
@login_required
def api_update_settings() -> tuple[Response, int]:
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return _api_error(400, "VALIDATION_ERROR", "Invalid JSON body.")
    conn, updated = get_db(), []
    if "name" in payload:
        new_name = str(payload.get("name") or "").strip()
        if len(new_name) < 2 or len(new_name) > 80:
            return _api_error(400, "VALIDATION_ERROR", "Name must be between 2 and 80 characters.")
        conn.execute("UPDATE users SET name = ? WHERE id = ?", (new_name, current_user.user_id))
        conn.commit()
        updated.append("name")
    if "new_password" in payload:
        user_row = models.get_user_by_id(conn, current_user.user_id)
        if user_row is None or not check_password_hash(user_row["password_hash"], str(payload.get("current_password") or "")):
            return _api_error(400, "INVALID_PASSWORD", "Current password is incorrect.")
        new_pw = str(payload.get("new_password") or "")
        pw_errors = validate_password(new_pw)
        if pw_errors:
            return _api_error(400, "WEAK_PASSWORD", " ".join(pw_errors))
        if new_pw != str(payload.get("confirm_password") or ""):
            return _api_error(400, "VALIDATION_ERROR", "New passwords do not match.")
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (generate_password_hash(new_pw, method="scrypt"), current_user.user_id))
        conn.commit()
        updated.append("password")
    if not updated:
        return _api_error(400, "VALIDATION_ERROR", "No editable settings provided.")
    models.log_activity(conn, user_id=current_user.user_id, action="settings.update", detail=f"updated={','.join(updated)}", ip=(request.remote_addr or "").strip())
    return jsonify({"updated": updated}), 200


@settings_bp.get("/api/admin/users")
@admin_required
def api_admin_users() -> tuple[Response, int]:
    page, per_page = max(1, request.args.get("page", default=1, type=int)), int(current_app.config.get("PER_PAGE", 25))
    items, total = models.list_users(get_db(), page=page, per_page=per_page)
    return jsonify({"items": items, "total": total, "page": page, "per_page": per_page}), 200


@settings_bp.get("/api/admin/activity-logs")
@admin_required
def api_admin_activity_logs() -> tuple[Response, int]:
    page, per_page = max(1, request.args.get("page", default=1, type=int)), int(current_app.config.get("PER_PAGE", 25))
    items, total = models.list_activity_logs(get_db(), page=page, per_page=per_page)
    return jsonify({"items": items, "total": total, "page": page, "per_page": per_page}), 200
EOF
