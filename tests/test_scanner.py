"""M7 job queue, worker recovery, policy recheck, failure, and ownership tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from werkzeug.security import generate_password_hash

from app import create_app
from database import models
from database.db import open_connection
from modules.discovery import compute_policy_hash, refresh_programs
from modules.target_guard import TargetGuard
from scanner.scan_engine import ModuleOutcome, execute_scan_job
from scanner.task_manager import claim_next_job, recover_stale_jobs

PW = "StrongPass!2026"


@pytest.fixture()
def scan_env(tmp_path: Path):
    db_file = tmp_path / "scan_test.db"
    app = create_app(
        env_name="testing",
        config_overrides={"DATABASE_PATH": str(db_file), "WTF_CSRF_ENABLED": False},
    )
    conn = open_connection(db_file)
    try:
        user_a = models.create_user(
            conn, name="User A", email="a@example.com", password_hash=generate_password_hash(PW)
        )
        user_b = models.create_user(
            conn, name="User B", email="b@example.com", password_hash=generate_password_hash(PW)
        )
        refresh_programs(conn, {"APP_ENV": "testing"}, include_samples=True)
        programs, _ = models.list_programs(conn)
        corp = next(p for p in programs if "Example Corp" in p["name"])
        auth_a = models.create_authorization_record(
            conn,
            user_id=user_a,
            program_id=corp["id"],
            target_url="https://api.example.com/",
            matched_scope_id=None,
            status="verified",
            policy_hash=corp["policy_hash"],
            expires_at=(datetime.now(timezone.utc) + timedelta(hours=4)).isoformat(),
        )
        yield app, conn, user_a, user_b, corp, auth_a
    finally:
        conn.close()


def test_url_alone_cannot_start_scan_without_auth_or_passive_confirm(scan_env) -> None:
    app, _conn, _ua, _ub, _corp, _auth_a = scan_env
    client = app.test_client()
    client.post("/api/auth/login", json={"email": "a@example.com", "password": PW})

    resp = client.post("/api/scans", json={"target_url": "https://api.example.com/"})
    assert resp.status_code == 403
    assert resp.get_json()["error"]["code"] == "AUTHORIZATION_REQUIRED"

    passive = client.post(
        "/api/scans",
        json={"target_url": "https://api.example.com/", "confirm_passive_only": True},
    )
    assert passive.status_code == 202
    assert passive.get_json()["mode"] == "passive_only"


def test_cross_user_cannot_read_or_cancel_another_users_scan(scan_env) -> None:
    app, _conn, _ua, _ub, _corp, auth_a = scan_env
    client = app.test_client()
    client.post("/api/auth/login", json={"email": "a@example.com", "password": PW})
    created = client.post(
        "/api/scans",
        json={"target_url": "https://api.example.com/", "authorization_id": auth_a},
    )
    assert created.status_code == 202
    scan_id = created.get_json()["scan_id"]
    client.post("/api/auth/logout")

    client.post("/api/auth/login", json={"email": "b@example.com", "password": PW})
    assert client.get(f"/api/scans/{scan_id}").status_code == 404
    assert client.post(f"/api/scans/{scan_id}/cancel").status_code == 404


def test_atomic_claim_and_stale_worker_recovery(scan_env) -> None:
    _app, conn, user_a, _ub, _corp, auth_a = scan_env
    scan_id = models.create_scan_job(
        conn,
        user_id=user_a,
        authorization_id=auth_a,
        target_url="https://api.example.com/",
        mode="authorized_active",
    )
    first_claim = claim_next_job(conn)
    second_claim = claim_next_job(conn)
    assert first_claim is not None and first_claim["id"] == scan_id
    assert second_claim is None

    # Simulate worker crash mid-scan
    models.update_scan_job_status(conn, scan_id, status="running", progress=40)
    recovered = recover_stale_jobs(conn)
    assert recovered == 1
    assert models.get_scan_job_by_id(conn, scan_id)["status"] == "failed"


def test_policy_change_before_execution_blocks_active_checks(scan_env) -> None:
    _app, conn, user_a, _ub, _corp, auth_a = scan_env
    scan_id = models.create_scan_job(
        conn,
        user_id=user_a,
        authorization_id=auth_a,
        target_url="https://api.example.com/",
        mode="authorized_active",
    )
    job = claim_next_job(conn)
    active_called = []

    def fake_active(_ctx):
        active_called.append(True)
        return ModuleOutcome("done", "should never run")

    guard = TargetGuard(app_env="testing", resolver=lambda _h, _p: ["93.184.216.34"])
    status = execute_scan_job(
        conn,
        job,
        guard,
        {"DEFAULT_RATE_LIMIT_RPS": 1.0},
        handlers={"xss_active": fake_active},
        live_policy_fetcher=lambda _p: "MODIFIED POLICY TEXT",
    )
    assert status == "blocked"
    assert active_called == []


def test_module_error_never_counts_as_passed(scan_env) -> None:
    _app, conn, user_a, _ub, _corp, auth_a = scan_env
    scan_id = models.create_scan_job(
        conn,
        user_id=user_a,
        authorization_id=auth_a,
        target_url="https://api.example.com/",
        mode="authorized_active",
    )
    job = claim_next_job(conn)

    def ok_handler(_ctx):
        return ModuleOutcome("done", "Checked OK")

    def boom_handler(_ctx):
        raise RuntimeError("simulated crash")

    guard = TargetGuard(app_env="testing", resolver=lambda _h, _p: ["93.184.216.34"])
    status = execute_scan_job(
        conn,
        job,
        guard,
        {"DEFAULT_RATE_LIMIT_RPS": 1.0},
        handlers={"dns_intel": ok_handler, "ssl_tls": boom_handler},
    )
    assert status == "partial"
    results = {r["module"]: r for r in models.list_scan_results_for_scan(conn, scan_id)}
    assert results["dns_intel"]["status"] == "done"
    assert results["ssl_tls"]["status"] == "failed"


def test_cancelled_scan_stops_before_running_modules(scan_env) -> None:
    _app, conn, user_a, _ub, _corp, auth_a = scan_env
    scan_id = models.create_scan_job(
        conn,
        user_id=user_a,
        authorization_id=auth_a,
        target_url="https://api.example.com/",
        mode="authorized_active",
    )
    job = claim_next_job(conn)
    models.request_scan_cancel(conn, scan_id, user_id=user_a)

    called = []
    guard = TargetGuard(app_env="testing", resolver=lambda _h, _p: ["93.184.216.34"])
    status = execute_scan_job(
        conn,
        job,
        guard,
        {"DEFAULT_RATE_LIMIT_RPS": 1.0},
        handlers={"dns_intel": lambda _ctx: (called.append(1) or ModuleOutcome("done", "ok"))},
    )
    assert status == "cancelled"
    assert called == []
