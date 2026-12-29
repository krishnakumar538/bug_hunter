"""M16 PDF report generation, XML escaping, SHA-256, and ownership tests."""

from __future__ import annotations

import hashlib
from pathlib import Path

from werkzeug.security import generate_password_hash

from app import create_app
from database import models
from database.db import open_connection

PW = "StrongPass!2026"


def test_generate_download_and_cross_user_isolation(tmp_path: Path) -> None:
    db_file = tmp_path / "rep.db"
    rep_dir = tmp_path / "reports_out"
    app = create_app(
        env_name="testing",
        config_overrides={
            "DATABASE_PATH": str(db_file),
            "REPORTS_DIR": str(rep_dir),
            "WTF_CSRF_ENABLED": False,
        },
    )
    conn = open_connection(db_file)
    try:
        ua = models.create_user(
            conn, name="A", email="a@example.com", password_hash=generate_password_hash(PW)
        )
        models.create_user(
            conn, name="B", email="b@example.com", password_hash=generate_password_hash(PW)
        )
        scan_id = models.create_scan_job(
            conn,
            user_id=ua,
            authorization_id=None,
            target_url="https://example.com/",
            mode="passive_only",
            status="completed",
        )
        # Include XML/HTML chars and fake secret to test escaping & redaction.
        models.insert_vulnerability(
            conn,
            scan_id=scan_id,
            fingerprint="fp-pdf-1",
            title="<b>Escaped</b> finding",
            severity="High",
            vuln_type="Potential indicator",
            affected_url="https://example.com/?x=<script>",
            description="Contains <img src=x> characters.",
            evidence="api_key=must_never_appear_in_pdf",
            module="xss_passive",
        )
    finally:
        conn.close()

    client = app.test_client()
    client.post("/api/auth/login", json={"email": "a@example.com", "password": PW})
    assert client.get("/reports").status_code == 200

    gen = client.post(f"/api/scans/{scan_id}/report")
    assert gen.status_code == 201
    meta = gen.get_json()
    report_id = meta["report_id"]

    dl = client.get(meta["download_url"])
    assert dl.status_code == 200
    assert dl.mimetype == "application/pdf"
    assert dl.data.startswith(b"%PDF-")
    assert hashlib.sha256(dl.data).hexdigest() == meta["sha256"]
    assert dl.headers["X-Report-SHA256"] == meta["sha256"]
    assert b"must_never_appear_in_pdf" not in dl.data

    # User B cannot download or regenerate User A's report.
    client.post("/api/auth/logout")
    client.post("/api/auth/login", json={"email": "b@example.com", "password": PW})
    assert client.get(f"/api/reports/{report_id}/download").status_code == 404
    assert client.post(f"/api/scans/{scan_id}/report").status_code == 404
