"""M5 program discovery adapter, filter, role, and API tests."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from werkzeug.security import generate_password_hash

from app import create_app
from database import models
from database.db import open_connection
from modules.discovery import (
    compute_policy_hash,
    fetch_hackerone_programs,
    is_verification_stale,
    refresh_programs,
)

PW = "StrongPass!2026"


@pytest.fixture()
def prog_app(tmp_path: Path):
    db_file = tmp_path / "programs_test.db"
    app = create_app(
        env_name="testing",
        config_overrides={
            "DATABASE_PATH": str(db_file),
            "WTF_CSRF_ENABLED": False,
        },
    )
    conn = open_connection(db_file)
    try:
        models.create_user(
            conn,
            name="Researcher",
            email="res@example.com",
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
    finally:
        conn.close()
    return app


def _login(client, email: str) -> None:
    resp = client.post("/api/auth/login", json={"email": email, "password": PW})
    assert resp.status_code == 200


def test_programs_api_requires_auth_and_refresh_requires_admin(prog_app) -> None:
    client = prog_app.test_client()
    assert client.get("/api/programs").status_code == 401
    assert client.post("/api/programs/refresh").status_code == 401

    _login(client, "res@example.com")
    assert client.get("/api/programs").status_code == 200
    assert client.post("/api/programs/refresh").status_code == 403


def test_admin_refresh_seeds_sample_data_and_filters_work(prog_app) -> None:
    client = prog_app.test_client()
    _login(client, "admin@example.com")

    refresh_resp = client.post("/api/programs/refresh")
    assert refresh_resp.status_code == 200
    summary = refresh_resp.get_json()
    assert summary["programs_upserted"] == 2
    assert summary["sample_data_used"] is True

    all_resp = client.get("/api/programs").get_json()
    assert all_resp["total"] == 2

    filtered = client.get("/api/programs?search=Passive").get_json()
    assert filtered["total"] == 1
    assert filtered["items"][0]["automation_allowed"] is False

    pid = filtered["items"][0]["id"]
    detail = client.get(f"/api/programs/{pid}")
    assert detail.status_code == 200
    detail_json = detail.get_json()
    assert len(detail_json["in_scope"]) == 2
    assert len(detail_json["out_of_scope"]) == 1

    missing = client.get("/api/programs/99999")
    assert missing.status_code == 404
    assert missing.get_json()["error"]["code"] == "NOT_FOUND"


def test_production_never_auto_seeds_sample_programs(tmp_path: Path) -> None:
    db_file = tmp_path / "prod_prog.db"
    app = create_app(
        env_name="testing",
        config_overrides={"DATABASE_PATH": str(db_file)},
    )
    conn = open_connection(db_file)
    try:
        result = refresh_programs(conn, {"APP_ENV": "production"})
        assert result["programs_upserted"] == 0
        assert result["sample_data_used"] is False
    finally:
        conn.close()


def test_hackerone_adapter_defaults_automation_false() -> None:
    fake_resp = MagicMock()
    fake_resp.json.return_value = {
        "data": [
            {
                "attributes": {
                    "handle": "acme-example",
                    "name": "Acme Example",
                    "policy": "No automated scanners.",
                },
                "relationships": {
                    "structured_scopes": {
                        "data": [
                            {
                                "attributes": {
                                    "asset_type": "WILDCARD",
                                    "asset_identifier": "*.example.com",
                                    "eligible_for_submission": True,
                                }
                            },
                            {
                                "attributes": {
                                    "asset_type": "DOMAIN",
                                    "asset_identifier": "admin.example.com",
                                    "eligible_for_submission": False,
                                }
                            },
                        ]
                    }
                },
            }
        ]
    }
    fake_resp.raise_for_status.return_value = None

    with patch("modules.discovery.requests.get", return_value=fake_resp):
        entries = fetch_hackerone_programs("user", "token")

    assert len(entries) == 1
    assert entries[0].automation_allowed is False
    assert compute_policy_hash(entries[0].policy_text) == compute_policy_hash(
        "No automated scanners."
    )
    assert len(entries[0].scopes) == 2
    assert any(s.is_excluded for s in entries[0].scopes)


def test_staleness_and_policy_hash_helpers() -> None:
    assert is_verification_stale(None) is True
    assert is_verification_stale("2020-01-01T00:00:00+00:00") is True
    assert compute_policy_hash("hello   world") == compute_policy_hash("hello world")

