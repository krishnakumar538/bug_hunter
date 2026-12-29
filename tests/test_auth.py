cat > tests/test_auth.py <<'EOF'
from app import create_app


def _make_app(tmp_path, csrf_enabled=False):
    return create_app("testing", {
        "DATABASE_PATH": str(tmp_path / "auth.db"),
        "REPORTS_DIR": str(tmp_path / "r"),
        "LOG_DIR": str(tmp_path / "l"),
        "WTF_CSRF_ENABLED": csrf_enabled,
    })


def test_register_login_logout_flow(tmp_path):
    client = _make_app(tmp_path).test_client()
    r = client.post("/api/auth/register", json={
        "name": "Alice Tester", "email": "alice@example.com",
        "password": "StrongPassword!123", "confirm_password": "StrongPassword!123",
        "authorized_use_accepted": True,
    })
    assert r.status_code == 201
    assert r.get_json()["user"]["role"] == "researcher"
    assert client.post("/api/auth/logout").status_code == 200
    assert client.get("/api/dashboard").status_code == 401
    assert client.post("/api/auth/login", json={"email": "alice@example.com", "password": "StrongPassword!123"}).status_code == 200


def test_csrf_enforced_when_enabled(tmp_path):
    client = _make_app(tmp_path, csrf_enabled=True).test_client()
    r = client.post("/api/auth/login", json={"email": "a@example.com", "password": "wrong"})
    assert r.status_code == 400
    assert r.get_json()["error"]["code"] == "CSRF_ERROR"
EOF
