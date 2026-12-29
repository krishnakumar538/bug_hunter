"""M2 database schema, constraint, ownership, deduplication, and backup tests."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from app import create_app
from database.db import backup_database, init_db, open_connection, restore_database
from database import models


@pytest.fixture()
def db_conn(tmp_path: Path):
    db_file = tmp_path / "test_bughunter.db"
    init_db(db_file)
    conn = open_connection(db_file)
    try:
        yield conn, db_file
    finally:
        conn.close()


def test_wal_mode_and_foreign_keys_enabled(db_conn) -> None:
    conn, _ = db_conn
    journal = conn.execute("PRAGMA journal_mode;").fetchone()[0]
    fk = conn.execute("PRAGMA foreign_keys;").fetchone()[0]
    assert journal.lower() == "wal"
    assert fk == 1


def test_unique_email_and_role_check(db_conn) -> None:
    conn, _ = db_conn
    models.create_user(
        conn, name="Alice", email="alice@example.com", password_hash="hash1"
    )
    with pytest.raises(sqlite3.IntegrityError):
        models.create_user(
            conn, name="Alice2", email="ALICE@example.com", password_hash="hash2"
        )
    with pytest.raises(sqlite3.IntegrityError):
        models.create_user(
            conn,
            name="BadRole",
            email="bad@example.com",
            password_hash="hash3",
            role="superadmin",
        )


def test_foreign_key_enforcement_rejects_orphan_scan(db_conn) -> None:
    conn, _ = db_conn
    with pytest.raises(sqlite3.IntegrityError):
        models.create_scan_job(
            conn,
            user_id=9999,
            authorization_id=None,
            target_url="https://example.com",
            mode="passive_only",
        )


def test_vulnerability_deduplication_and_validation_note_rule(db_conn) -> None:
    conn, _ = db_conn
    user_id = models.create_user(
        conn, name="Alice", email="alice@example.com", password_hash="hash1"
    )
    scan_id = models.create_scan_job(
        conn,
        user_id=user_id,
        authorization_id=None,
        target_url="https://example.com",
        mode="passive_only",
    )

    first = models.insert_vulnerability(
        conn,
        scan_id=scan_id,
        fingerprint="abc123",
        title="Missing HSTS",
        severity="Medium",
        vuln_type="Configuration observation",
        affected_url="https://example.com",
        description="Strict-Transport-Security header not present.",
    )
    duplicate = models.insert_vulnerability(
        conn,
        scan_id=scan_id,
        fingerprint="abc123",
        title="Missing HSTS (duplicate)",
        severity="Medium",
        vuln_type="Configuration observation",
        affected_url="https://example.com",
        description="Should be ignored.",
    )
    assert first is True
    assert duplicate is False

    items, total = models.list_vulnerabilities_for_scan(conn, scan_id, user_id=user_id)
    assert total == 1
    vuln_id = items[0]["id"]

    with pytest.raises(ValueError, match="technical validation note"):
        models.update_vulnerability_validation_status(
            conn,
            vuln_id,
            user_id=user_id,
            validation_status="Confirmed",
            validation_note="",
        )

    assert (
        models.update_vulnerability_validation_status(
            conn,
            vuln_id,
            user_id=user_id,
            validation_status="Confirmed",
            validation_note="Verified header absent across HTTPS responses.",
        )
        is True
    )


def test_user_ownership_isolation_across_scans_findings_reports(db_conn) -> None:
    conn, _ = db_conn
    user_a = models.create_user(
        conn, name="User A", email="a@example.com", password_hash="h1"
    )
    user_b = models.create_user(
        conn, name="User B", email="b@example.com", password_hash="h2"
    )
    scan_a = models.create_scan_job(
        conn,
        user_id=user_a,
        authorization_id=None,
        target_url="https://example.com",
        mode="passive_only",
    )
    models.insert_vulnerability(
        conn,
        scan_id=scan_a,
        fingerprint="fp-1",
        title="Weak cookie flag",
        severity="Low",
        vuln_type="Configuration observation",
        affected_url="https://example.com",
        description="Cookie missing SameSite.",
    )
    report_a = models.create_report(
        conn,
        scan_id=scan_a,
        file_path="reports_output/scan_a.pdf",
        sha256="0" * 64,
    )

    assert models.get_scan_job_by_id(conn, scan_a, user_id=user_b) is None
    assert models.get_report_by_id(conn, report_a, user_id=user_b) is None
    items_b, total_b = models.list_vulnerabilities_for_scan(conn, scan_a, user_id=user_b)
    assert items_b == [] and total_b == 0
    assert models.get_scan_job_by_id(conn, scan_a, user_id=user_a) is not None


def test_parameterized_search_resists_sqli(db_conn) -> None:
    conn, _ = db_conn
    models.upsert_program(
        conn,
        name="Example Safe Program",
        platform="manual",
        program_url="https://example.com/program",
        policy_url="https://example.com/policy",
    )
    rows, total = models.list_programs(conn, search="' OR '1'='1")
    assert rows == []
    assert total == 0


def test_backup_and_restore_round_trip(db_conn, tmp_path: Path) -> None:
    conn, db_file = db_conn
    models.create_user(
        conn, name="Backup User", email="backup@example.com", password_hash="h1"
    )
    backup_file = tmp_path / "backups" / "bughunter_backup.db"
    restored_file = tmp_path / "restored" / "bughunter.db"

    backup_database(db_file, backup_file)
    assert backup_file.exists()

    restore_database(backup_file, restored_file)
    restored_conn = open_connection(restored_file)
    try:
        user = models.get_user_by_email(restored_conn, "backup@example.com")
        assert user is not None and user["name"] == "Backup User"
    finally:
        restored_conn.close()


def test_health_endpoint_reports_database_ok(tmp_path: Path) -> None:
    db_file = tmp_path / "app.db"
    test_app = create_app(
        env_name="testing",
        config_overrides={"DATABASE_PATH": str(db_file)},
    )
    client = test_app.test_client()
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.get_json()["database"] == "ok"

