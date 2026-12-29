"""M6 scope matching, normalization, exclusions, policy recheck, and API tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from werkzeug.security import generate_password_hash

from app import create_app
from database import models
from database.db import open_connection
from modules.discovery import compute_policy_hash, refresh_programs
from modules.scope_validator import (
    evaluate_target,
    make_scope_checker,
    recheck_authorization_for_scan,
)
from modules.target_guard import BlockedTargetError


def _sample_program(automation_allowed: bool = True, stale: bool = False) -> dict:
    ts = (
        (datetime.now(timezone.utc) - timedelta(hours=48)).isoformat()
        if stale
        else datetime.now(timezone.utc).isoformat()
    )
    return {
        "id": 1,
        "name": "Example Corp (Sample)",
        "policy_hash": compute_policy_hash("policy v1"),
        "verified_at": ts,
        "rate_limit": 2.0,
        "automation_allowed": 1 if automation_allowed else 0,
    }


def _sample_scopes() -> list[dict]:
    return [
        {"id": 1, "pattern": "example.com", "scope_type": "domain", "is_excluded": 0},
        {"id": 2, "pattern": "*.example.com", "scope_type": "wildcard", "is_excluded": 0},
        {"id": 3, "pattern": "admin.example.com", "scope_type": "domain", "is_excluded": 1},
        {"id": 4, "pattern": "/logout", "scope_type": "path", "is_excluded": 1},
        {"id": 5, "pattern": "/billing/*", "scope_type": "path", "is_excluded": 1},
    ]


def test_wildcard_matches_subdomain_not_lookalikes() -> None:
    prog = _sample_program()
    scopes = [
        {"id": 10, "pattern": "*.example.com", "scope_type": "wildcard", "is_excluded": 0}
    ]
    assert evaluate_target("https://api.example.com/", prog, scopes, policy_accepted=True).status == "verified"
    assert evaluate_target("https://API.EXAMPLE.COM./", prog, scopes, policy_accepted=True).status == "verified"
    # Apex NOT included unless separately listed
    assert evaluate_target("https://example.com/", prog, scopes, policy_accepted=True).status == "blocked"
    # Lookalikes strictly rejected
    assert evaluate_target("https://badexample.com/", prog, scopes, policy_accepted=True).status == "blocked"
    assert evaluate_target("https://example.com.evil.test/", prog, scopes, policy_accepted=True).status == "blocked"


def test_exclusions_always_override_inclusions_including_paths() -> None:
    prog = _sample_program()
    scopes = _sample_scopes()

    assert evaluate_target("https://admin.example.com/", prog, scopes, policy_accepted=True).code == "EXCLUDED_SCOPE"
    assert evaluate_target("https://api.example.com/logout", prog, scopes, policy_accepted=True).code == "EXCLUDED_SCOPE"
    assert evaluate_target("https://api.example.com/billing/invoice", prog, scopes, policy_accepted=True).code == "EXCLUDED_SCOPE"
    # Traversal and percent-encoding cannot bypass path exclusion
    assert evaluate_target("https://api.example.com/public/../billing/pay", prog, scopes, policy_accepted=True).code == "EXCLUDED_SCOPE"
    assert evaluate_target("https://api.example.com/%62illing/pay", prog, scopes, policy_accepted=True).code == "EXCLUDED_SCOPE"
    # Non-excluded sibling path stays allowed
    assert evaluate_target("https://api.example.com/logout-help", prog, scopes, policy_accepted=True).status == "verified"


def test_embedded_credentials_and_non_standard_port_rejected() -> None:
    prog = _sample_program()
    scopes = _sample_scopes()
    assert evaluate_target("https://user:pass@api.example.com/", prog, scopes, policy_accepted=True).code == "EMBEDDED_CREDENTIALS"
    assert evaluate_target("https://api.example.com:8443/", prog, scopes, policy_accepted=True).status == "blocked"


def test_passive_only_when_policy_unaccepted_stale_or_disallows_automation() -> None:
    scopes = _sample_scopes()
    assert evaluate_target("https://api.example.com/", _sample_program(True, False), scopes, policy_accepted=False).status == "passive_only"
    assert evaluate_target("https://api.example.com/", _sample_program(False, False), scopes, policy_accepted=True).status == "passive_only"
    assert evaluate_target("https://api.example.com/", _sample_program(True, True), scopes, policy_accepted=True).status == "passive_only"


def test_recheck_blocks_active_when_policy_changed_or_unreachable() -> None:
    prog = _sample_program()
    scopes = _sample_scopes()
    record = {
        "target_url": "https://api.example.com/",
        "status": "verified",
        "policy_hash": prog["policy_hash"],
        "expires_at": (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat(),
    }

    assert recheck_authorization_for_scan(record, prog, scopes, live_policy_fetcher=lambda _p: "policy v1").status == "verified"
    assert recheck_authorization_for_scan(record, prog, scopes, live_policy_fetcher=lambda _p: "policy v2 changed").code == "POLICY_CHANGED"
    assert recheck_authorization_for_scan(record, prog, scopes, live_policy_fetcher=lambda _p: None).code == "POLICY_UNREACHABLE"


def test_scope_checker_blocks_out_of_scope_and_excluded_redirects() -> None:
    checker = make_scope_checker(_sample_program(), _sample_scopes())
    checker("https://api.example.com/ok")  # should not raise
    with pytest.raises(BlockedTargetError, match="OUT_OF_SCOPE|outside"):
        checker("https://example.com.evil.test/")
    with pytest.raises(BlockedTargetError, match="EXCLUDED_SCOPE|exclusion"):
        checker("https://api.example.com/billing/card")


def test_verify_authorization_api_persists_record(tmp_path: Path) -> None:
    db_file = tmp_path / "authz.db"
    app = create_app(
        env_name="testing",
        config_overrides={"DATABASE_PATH": str(db_file), "WTF_CSRF_ENABLED": False},
    )
    conn = open_connection(db_file)
    try:
        pw = "StrongPass!2026"
        models.create_user(
            conn,
            name="Tester",
            email="tester@example.com",
            password_hash=generate_password_hash(pw, method="scrypt"),
            role="researcher",
        )
        refresh_programs(conn, {"APP_ENV": "testing"}, include_samples=True)
        programs, _ = models.list_programs(conn)
        example_corp = next(p for p in programs if "Example Corp" in p["name"])
    finally:
        conn.close()

    client = app.test_client()
    assert client.post("/api/auth/login", json={"email": "tester@example.com", "password": pw}).status_code == 200

    resp = client.post(
        "/api/authorizations/verify",
        json={
            "program_id": example_corp["id"],
            "target_url": "https://api.example.com/dashboard",
            "policy_accepted": True,
        },
    )
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["status"] == "verified"
    assert body["authorization_id"] is not None
    assert len(body["checkpoints"]) == 4

