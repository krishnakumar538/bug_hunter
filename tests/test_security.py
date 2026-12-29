cat > tests/test_security.py <<'EOF'
import pytest
from app import create_app
from database import models
from database.db import open_connection
from modules.target_guard import BlockedTargetError, parse_and_validate_url
from modules.vulnerability_manager import change_validation_status, mask_secrets


def test_non_http_schemes_blocked():
    for bad in ("file:///etc/passwd", "ftp://example.com/", "gopher://127.0.0.1:80/"):
        with pytest.raises(BlockedTargetError):
            parse_and_validate_url(bad)


def test_ai_cannot_confirm_and_secrets_masked(tmp_path):
    app = create_app("testing", {"DATABASE_PATH": str(tmp_path / "sec.db"), "REPORTS_DIR": str(tmp_path / "r"), "LOG_DIR": str(tmp_path / "l"), "WTF_CSRF_ENABLED": False})
    conn = open_connection(app.config["DATABASE_PATH"])
    try:
        uid = models.create_user(conn, name="Alice", email="a@example.com", password_hash="h")
        sid = models.create_scan_job(conn, user_id=uid, authorization_id=None, target_url="https://example.com", mode="passive_only", status="completed")
        cur = conn.execute(
            "INSERT INTO vulnerabilities (scan_id, fingerprint, title, severity, type, affected_url, description, evidence, created_at) VALUES (?, 'fp1', 'Header missing', 'Low', 'Configuration observation', 'https://example.com', 'd', 'e', '2026-12-29')",
            (sid,),
        )
        conn.commit()
        fid = int(cur.lastrowid)
        with pytest.raises(ValueError):
            change_validation_status(conn, fid, user_id=uid, new_status="Confirmed", validation_note="AI says yes", actor_is_ai=True)
    finally:
        conn.close()
    assert "sk-1234567890abcdef" not in mask_secrets("Authorization: Bearer sk-1234567890abcdef")


def test_user_isolation_and_public_mode_gate(tmp_path):
    app = create_app("testing", {"DATABASE_PATH": str(tmp_path / "iso.db"), "REPORTS_DIR": str(tmp_path / "r"), "LOG_DIR": str(tmp_path / "l"), "WTF_CSRF_ENABLED": False})
    c1, c2 = app.test_client(), app.test_client()
    c1.post("/api/auth/register", json={"name": "User One", "email": "u1@example.com", "password": "StrongPassword!123", "confirm_password": "StrongPassword!123", "authorized_use_accepted": True})
    c2.post("/api/auth/register", json={"name": "User Two", "email": "u2@example.com", "password": "StrongPassword!123", "confirm_password": "StrongPassword!123", "authorized_use_accepted": True})
    # No authorization and no passive confirmation -> 403
    blocked = c1.post("/api/scans", json={"target_url": "https://example.com"})
    assert blocked.status_code == 403
    created = c1.post("/api/scans", json={"target_url": "https://example.com", "confirm_passive_only": True})
    assert created.status_code == 202
    scan_id = created.get_json()["scan_id"]
    # User 2 cannot read User 1's scan
    assert c2.get(f"/api/scans/{scan_id}").status_code == 404
    assert c2.post(f"/api/scans/{scan_id}/cancel").status_code == 404
EOF
