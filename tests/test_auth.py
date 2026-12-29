"""M3 authentication, CSRF, password policy, role guard, and rate-limit tests."""

from __future__ import annotations

from pathlib import Path

import pytest
from flask import jsonify
from werkzeug.security import generate_password_hash

from app import create_app
from database import models
from database.db import open_connection
from routes.auth import admin_required

STRONG_PW = "StrongPass!2026"


@pytest.fixture()
def auth_app(tmp_path: Path):
    db_file = tmp_path / "auth_test.db"
    app = create_app(
        env_name="testing",
        config_overrides={
            "DATABASE_PATH": str(db_file),
            "WTF_CSRF_ENABLED": False,
        },
    )

    @app.get("/api/test-admin-only")
    @admin_required
    def _admin_probe():
        return jsonify({"ok": True})

    return app


def test_login_page_renders_with_csrf_meta(tmp_path: Path) -> None:
    app = create_app(
        env_name="testing",
        config_overrides={"DATABASE_PATH": str(tmp_path / "csrf.db")},
    )
    client = app.test_client()
    resp = client.get("/login")
    assert resp.status_code == 200
    assert b'name="csrf-token"' in resp.data
    assert b"Create account" in resp.data


def test_csrf_rejects_post_without_token(tmp_path: Path) -> None:
    app = create_app(
        env_name="testing",
        config_overrides={
            "DATABASE_PATH": str(tmp_path / "csrf_req.db"),
            "WTF_CSRF_ENABLED": True,
        },
    )
    client = app.test_client()
    resp = client.post(
        "/api/auth/login",
        json={"email": "a@example.com", "password": "wrong"},
    )
    assert resp.status_code == 400
    assert resp.get_json()["error"]["code"] == "CSRF_ERROR"


def test_register_forces_researcher_role_and_hashes_password(auth_app) -> None:
    client = auth_app.test_client()
    resp = client.post(
        "/api/auth/register",
        json={
            "name": "Jane Researcher",
            "email": "jane@example.com",
            "password": STRONG_PW,
            "confirm_password": STRONG_PW,
            "authorized_use_accepted": True,
            "role": "admin",  # must be ignored
        },
    )
    assert resp.status_code == 201
    body = resp.get_json()
    assert body["user"]["role"] == "researcher"
    assert "password_hash" not in body["user"]

    conn = open_connection(auth_app.config["DATABASE_PATH"])
    try:
        stored = models.get_user_by_email(conn, "jane@example.com")
        assert stored is not None
        assert stored["password_hash"] != STRONG_PW
        assert stored["role"] == "researcher"
    finally:
        conn.close()


def test_register_rejects_weak_password_or_unchecked_agreement(auth_app) -> None:
    client = auth_app.test_client()
    r1 = client.post(
        "/api/auth/register",
        json={
            "name": "Bob",
            "email": "bob@example.com",
            "password": "weak",
            "confirm_password": "weak",
            "authorized_use_accepted": True,
        },
    )
    assert r1.status_code == 400
    assert r1.get_json()["error"]["code"] == "WEAK_PASSWORD"

    r2 = client.post(
        "/api/auth/register",
        json={
            "name": "Bob",
            "email": "bob@example.com",
            "password": STRONG_PW,
            "confirm_password": STRONG_PW,
            "authorized_use_accepted": False,
        },
    )
    assert r2.status_code == 400


def test_login_generic_error_and_logout_flow(auth_app) -> None:
    client = auth_app.test_client()
    client.post(
        "/api/auth/register",
        json={
            "name": "Jane",
            "email": "jane@example.com",
            "password": STRONG_PW,
            "confirm_password": STRONG_PW,
            "authorized_use_accepted": True,
        },
    )
    assert client.post("/api/auth/logout").status_code == 200

    bad_email = client.post(
        "/api/auth/login",
        json={"email": "nobody@example.com", "password": STRONG_PW},
    )
    bad_pw = client.post(
        "/api/auth/login",
        json={"email": "jane@example.com", "password": "WrongPassword!1"},
    )
    assert bad_email.status_code == 401
    assert bad_pw.status_code == 401
    assert bad_email.get_json()["error"]["message"] == bad_pw.get_json()["error"]["message"]

    ok = client.post(
        "/api/auth/login",
        json={"email": "jane@example.com", "password": STRONG_PW},
    )
    assert ok.status_code == 200
    assert client.post("/api/auth/logout").status_code == 200
    assert client.post("/api/auth/logout").status_code == 401


def test_admin_required_blocks_researcher_and_allows_admin(auth_app) -> None:
    client = auth_app.test_client()
    assert client.get("/api/test-admin-only").status_code == 401

    client.post(
        "/api/auth/register",
        json={
            "name": "Researcher",
            "email": "res@example.com",
            "password": STRONG_PW,
            "confirm_password": STRONG_PW,
            "authorized_use_accepted": True,
        },
    )
    assert client.get("/api/test-admin-only").status_code == 403
    client.post("/api/auth/logout")

    conn = open_connection(auth_app.config["DATABASE_PATH"])
    try:
        models.create_user(
            conn,
            name="Admin",
            email="admin@example.com",
            password_hash=generate_password_hash(STRONG_PW, method="scrypt"),
            role="admin",
        )
    finally:
        conn.close()

    assert (
        client.post(
            "/api/auth/login",
            json={"email": "admin@example.com", "password": STRONG_PW},
        ).status_code
        == 200
    )
    assert client.get("/api/test-admin-only").status_code == 200


def test_login_rate_limit_triggers_429(tmp_path: Path) -> None:
    app = create_app(
        env_name="testing",
        config_overrides={
            "DATABASE_PATH": str(tmp_path / "rl.db"),
            "WTF_CSRF_ENABLED": False,
            "RATELIMIT_ENABLED": True,
            "RATELIMIT_STORAGE_URI": "memory://",
        },
    )
    client = app.test_client()
    statuses = [
        client.post(
            "/api/auth/login",
            json={"email": "test@example.com", "password": "wrong"},
        ).status_code
        for _ in range(11)
    ]
    assert 429 in statuses
