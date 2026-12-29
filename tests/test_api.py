"""M15 dashboard, settings, admin endpoints, and findings UI tests."""

from __future__ import annotations

from pathlib import Path

import pytest
from werkzeug.security import generate_password_hash

from app import create_app
from database import models
from database.db import open_connection

PW = "StrongPass!2026"


@pytest.fixture()
def api_app(tmp_path: Path):
    db_file = tmp_path / "api_test.db"
    app = create_app(
        env_name="testing",
        config_overrides={
            "DATABASE_PATH": str(db_file),
            "WTF_CSRF_ENABLED": False,
            "ZAP_API_KEY": "hidden-zap-key-value-999",
        },
    )
    conn = open_connection(db_file)
    try:
        uid = models.create_user(
            conn,
            name="Alice",
            email="alice@example.com",
            password_hash=generate_password_hash(PW, method="scrypt"),
            role="researcher",
        )
        models.create_user(
            conn,
            name="Admin",
            email="admin@example.com",
            password_hash=generate_password_hash(PW, method="scrypt"),
            role="admin",
        )
        scan_id = models.create_scan_job(
            conn,
            user_id=uid,
            authorization_id=None,
            target_url="https://example.com/",
            mode="passive_only",
            status="completed",
        )
        models.insert_vulnerability(
            conn,
            scan_id=scan_id,
            fingerprint="fp-dash-1",
            title="Missing CSP",
            severity="Medium",
            vuln_type="Configuration observation",
            affected_url="https://example.com/",
            description="No CSP header.",
        )
    finally:
        conn.close()
    return app


def test_dashboard_and_pages_render_real_counts(api_app) -> None:
    client = api_app.test_client()
    assert client.get("/api/dashboard").status_code == 401

    client.post("/api/auth/login", json={"email": "alice@example.com", "password": PW})
    assert client.get("/dashboard").status_code == 200
    assert client.get("/vulnerabilities").status_code == 200
    assert client.get("/settings").status_code == 200

    dash = client.get("/api/dashboard").get_json()
    assert dash["total_scans"] == 1
    assert dash["completed_scans"] == 1
    assert dash["total_vulnerabilities"] == 1
    assert dash["severity_counts"]["Medium"] == 1


def test_settings_never_leaks_secrets_and_blocks_non_admin_tabs(api_app) -> None:
    client = api_app.test_client()
    client.post("/api/auth/login", json={"email": "alice@example.com", "password": PW})

    settings = client.get("/api/settings")
    assert settings.status_code == 200
    raw = settings.get_data(as_text=True)
    assert "hidden-zap-key-value-999" not in raw
    assert settings.get_json()["integrations"]["ZAP_API_KEY"] == "Configured"

    assert client.get("/api/admin/users").status_code == 403
    assert client.get("/api/admin/activity-logs").status_code == 403

    upd = client.patch("/api/settings", json={"name": "Alice Updated"})
    assert upd.status_code == 200
    client.post("/api/auth/logout")

    client.post("/api/auth/login", json={"email": "admin@example.com", "password": PW})
    assert client.get("/api/admin/users").status_code == 200
    assert client.get("/api/admin/activity-logs").status_code == 200
