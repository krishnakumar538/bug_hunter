"""Tests for admin-verified program import feeding Public Bug Bounty Mode."""

from __future__ import annotations

from pathlib import Path

from werkzeug.security import generate_password_hash

from app import create_app
from database import models
from database.db import open_connection

PW = "StrongPass!2026"


def test_admin_add_program_enables_public_mode_verification(tmp_path: Path) -> None:
    db_file = tmp_path / "admin_prog.db"
    app = create_app(
        env_name="testing",
        config_overrides={"DATABASE_PATH": str(db_file), "WTF_CSRF_ENABLED": False},
    )
    conn = open_connection(db_file)
    try:
        models.create_user(
            conn, name="Res", email="res@example.com", password_hash=generate_password_hash(PW), role="researcher"
        )
        models.create_user(
            conn, name="Adm", email="adm@example.com", password_hash=generate_password_hash(PW), role="admin"
        )
    finally:
        conn.close()

    client = app.test_client()
    client.post("/api/auth/login", json={"email": "res@example.com", "password": PW})
    assert client.post("/api/admin/programs", json={"name": "Nope"}).status_code == 403
    client.post("/api/auth/logout")

    client.post("/api/auth/login", json={"email": "adm@example.com", "password": PW})
    created = client.post(
        "/api/admin/programs",
        json={
            "name": "Example Bugcrowd Program",
            "platform": "bugcrowd",
            "program_url": "https://bugcrowd.com/example-test",
            "policy_url": "https://bugcrowd.com/example-test",
            "rate_limit": 1.0,
            "in_scope_patterns": "*.example.com\nexample.com",
            "excluded_patterns": "admin.example.com\n/logout",
            "policy_text": "Verified test policy rules: passive only, no brute force.",
            "automation_allowed": False,
        },
    )
    assert created.status_code == 201
    assert created.get_json()["automation_allowed"] is False

    # Immediately usable in Public Mode (returns Passive Only because automation_allowed=False)
    verdict = client.post(
        "/api/authorizations/verify-public",
        json={
            "target_url": "https://api.example.com",
            "platform": "bugcrowd",
            "policy_accepted": True,
        },
    ).get_json()
    assert verdict["display_status"] == "Passive Only"

    # Excluded domain still blocked as Out of Scope
    excluded = client.post(
        "/api/authorizations/verify-public",
        json={
            "target_url": "https://admin.example.com",
            "platform": "bugcrowd",
            "policy_accepted": True,
        },
    ).get_json()
    assert excluded["display_status"] == "Out of Scope"

