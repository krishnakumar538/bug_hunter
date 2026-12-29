cat > tests/test_public_and_admin.py <<'EOF'
from werkzeug.security import generate_password_hash
from app import create_app
from database import models
from database.db import open_connection


def _seed_admin(app):
    conn = open_connection(app.config["DATABASE_PATH"])
    try:
        models.create_user(conn, name="Admin", email="admin@example.com", password_hash=generate_password_hash("AdminStrongPass!123", method="scrypt"), role="admin")
    finally:
        conn.close()


def test_admin_add_program_and_public_verify(tmp_path):
    app = create_app("testing", {"DATABASE_PATH": str(tmp_path / "pub.db"), "REPORTS_DIR": str(tmp_path / "r"), "LOG_DIR": str(tmp_path / "l"), "WTF_CSRF_ENABLED": False})
    _seed_admin(app)
    client = app.test_client()
    assert client.post("/api/auth/login", json={"email": "admin@example.com", "password": "AdminStrongPass!123"}).status_code == 200
    add = client.post("/api/admin/programs", json={
        "name": "Acme VRP", "platform": "HackerOne",
        "program_url": "https://hackerone.com/acme",
        "policy_url": "https://hackerone.com/acme/policy_scopes",
        "rate_limit": 1.0, "automation_allowed": False,
        "policy_text": "Official Acme bug bounty policy summary text.",
        "in_scope_patterns": "*.acme.example", "excluded_patterns": "/admin",
    })
    assert add.status_code == 201
    v_ok = client.post("/api/authorizations/verify-public", json={"platform": "HackerOne", "target_url": "https://app.acme.example/", "policy_accepted": True})
    assert v_ok.status_code == 200
    assert v_ok.get_json()["display_status"] == "Passive Only"
    v_oos = client.post("/api/authorizations/verify-public", json={"platform": "HackerOne", "target_url": "https://other.example/", "policy_accepted": True})
    assert v_oos.status_code == 200
    assert v_oos.get_json()["display_status"] == "Out of Scope"
EOF
