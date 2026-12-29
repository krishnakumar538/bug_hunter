"""Tests for Public Bug Bounty Mode platform verification & status mapping."""

from __future__ import annotations

from pathlib import Path

import pytest
from werkzeug.security import generate_password_hash

from app import create_app
from database import models
from database.db import open_connection
from modules.discovery import compute_policy_hash

PW = "StrongPass!2026"


@pytest.fixture()
def pub_app(tmp_path: Path):
    db_file = tmp_path / "public_mode.db"
    app = create_app(
        env_name="testing",
        config_overrides={"DATABASE_PATH": str(db_file), "WTF_CSRF_ENABLED": False},
    )
    conn = open_connection(db_file)
    try:
        models.create_user(
            conn,
            name="Tester",
            email="tester@example.com",
            password_hash=generate_password_hash(PW, method="scrypt"),
            role="researcher",
        )
        # Seed one verified-capable test program on HackerOne (example.com only)
        pid = models.upsert_program(
            conn,
            name="Example H1 Program (Test)",
            platform="hackerone",
            program_url="https://hackerone.com/example-test",
            policy_url="https://hackerone.com/example-test",
            rate_limit=1.0,
            restrictions="Low rate only.",
            automation_allowed=True,
            policy_hash=compute_policy_hash("test policy"),
            verified_at=models.utc_now_iso(),
        )
        models.replace_program_scopes(
            conn,
            pid,
            [
                {"pattern": "*.example.com", "scope_type": "wildcard", "is_excluded": False},
                {"pattern": "/billing/*", "scope_type": "path", "is_excluded": True},
            ],
        )
        # Seed one passive-only Google Bug Hunters record
        gid = models.upsert_program(
            conn,
            name="Google VRP (Reference Test)",
            platform="google_bug_hunters",
            program_url="https://bughunters.google.com/",
            policy_url="https://bughunters.google.com/",
            rate_limit=1.0,
            restrictions="Manual review required.",
            automation_allowed=False,
            policy_hash=compute_policy_hash("vrp ref"),
            verified_at=models.utc_now_iso(),
        )
        models.replace_program_scopes(
            conn,
            gid,
            [{"pattern": "example.org", "scope_type": "domain", "is_excluded": False}],
        )
    finally:
        conn.close()
    return app


def _login(client) -> None:
    assert client.post("/api/auth/login", json={"email": "tester@example.com", "password": PW}).status_code == 200


def test_public_mode_all_four_statuses(pub_app) -> None:
    client = pub_app.test_client()
    _login(client)

    assert client.get("/scanner").status_code == 200

    # 1. Verified
    v = client.post(
        "/api/authorizations/verify-public",
        json={"target_url": "https://api.example.com", "platform": "hackerone", "policy_accepted": True},
    ).get_json()
    assert v["display_status"] == "Verified"
    assert v["authorization_id"] is not None

    # 2. Passive Only
    p = client.post(
        "/api/authorizations/verify-public",
        json={"target_url": "https://example.org", "platform": "google_bug_hunters", "policy_accepted": True},
    ).get_json()
    assert p["display_status"] == "Passive Only"

    # 3. Out of Scope (lookalike & excluded path)
    o1 = client.post(
        "/api/authorizations/verify-public",
        json={"target_url": "https://example.com.evil.test", "platform": "hackerone", "policy_accepted": True},
    ).get_json()
    o2 = client.post(
        "/api/authorizations/verify-public",
        json={"target_url": "https://api.example.com/billing/pay", "platform": "hackerone", "policy_accepted": True},
    ).get_json()
    assert o1["display_status"] == "Out of Scope"
    assert o2["display_status"] == "Out of Scope"

    # 4. Blocked (unseeded platform & embedded credentials)
    b1 = client.post(
        "/api/authorizations/verify-public",
        json={"target_url": "https://example.com", "platform": "intigriti", "policy_accepted": True},
    ).get_json()
    b2 = client.post(
        "/api/authorizations/verify-public",
        json={"target_url": "https://user:pass@api.example.com", "platform": "hackerone", "policy_accepted": True},
    ).get_json()
    assert b1["display_status"] == "Blocked"
    assert b2["display_status"] == "Blocked"


def test_public_mode_rejects_unknown_platform(pub_app) -> None:
    client = pub_app.test_client()
    _login(client)
    resp = client.post(
        "/api/authorizations/verify-public",
        json={"target_url": "https://example.com", "platform": "random_site", "policy_accepted": True},
    )
    assert resp.status_code == 400
    assert resp.get_json()["error"]["code"] == "INVALID_PLATFORM"
