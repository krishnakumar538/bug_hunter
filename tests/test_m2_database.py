cat > tests/test_m2_database.py <<'EOF'
import sqlite3
import pytest
from database import models
from database.db import backup_database, init_db, open_connection, restore_database


def test_schema_foreign_keys_and_backup_restore(tmp_path):
    db_path = tmp_path / "bh.db"
    bak_path = tmp_path / "bh.bak.db"
    restored_path = tmp_path / "bh.restored.db"
    init_db(db_path)
    conn = open_connection(db_path)
    try:
        uid = models.create_user(conn, name="Alice", email="alice@example.com", password_hash="hash")
        sid = models.create_scan_job(conn, user_id=uid, authorization_id=None, target_url="https://example.com", mode="passive_only", status="queued")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("INSERT INTO scan_jobs (user_id, target_url, mode, status, created_at) VALUES (9999, 'https://x.com', 'passive_only', 'queued', 'now')")
        assert models.get_scan_job_by_id(conn, sid, user_id=uid) is not None
        assert models.get_scan_job_by_id(conn, sid, user_id=uid + 1) is None
    finally:
        conn.close()
    backup_database(db_path, bak_path)
    restore_database(bak_path, restored_path)
    rconn = open_connection(restored_path)
    try:
        assert models.get_user_by_email(rconn, "alice@example.com") is not None
    finally:
        rconn.close()
EOF
