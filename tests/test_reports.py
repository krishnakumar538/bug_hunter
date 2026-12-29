cat > tests/test_reports.py <<'EOF'
from app import create_app


def test_generate_and_download_pdf_report_with_sha256(tmp_path):
    app = create_app("testing", {"DATABASE_PATH": str(tmp_path / "rep.db"), "REPORTS_DIR": str(tmp_path / "reports"), "LOG_DIR": str(tmp_path / "l"), "WTF_CSRF_ENABLED": False})
    client = app.test_client()
    client.post("/api/auth/register", json={"name": "Rep User", "email": "rep@example.com", "password": "StrongPassword!123", "confirm_password": "StrongPassword!123", "authorized_use_accepted": True})
    scan_id = client.post("/api/scans", json={"target_url": "https://example.com", "confirm_passive_only": True}).get_json()["scan_id"]
    gen = client.post(f"/api/scans/{scan_id}/report")
    assert gen.status_code == 201
    data = gen.get_json()
    dl = client.get(data["download_url"])
    assert dl.status_code == 200
    assert dl.headers.get("Content-Type", "").startswith("application/pdf")
    assert dl.headers.get("X-Report-SHA256") == data["sha256"]
EOF
