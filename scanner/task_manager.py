cat > scanner/task_manager.py <<'EOF'
"""SQLite-backed job queue, atomic claiming, cancellation, and recovery."""

from __future__ import annotations

import sqlite3
from typing import Any

from database import models


def claim_next_job(conn: sqlite3.Connection) -> dict[str, Any] | None:
    conn.execute("BEGIN IMMEDIATE")
    try:
        row = conn.execute("SELECT * FROM scan_jobs WHERE status = 'queued' ORDER BY id ASC LIMIT 1").fetchone()
        if row is None:
            conn.commit()
            return None
        scan_id = int(row["id"])
        if int(row["cancel_requested"]):
            conn.execute("UPDATE scan_jobs SET status = 'cancelled', finished_at = ? WHERE id = ?", (models.utc_now_iso(), scan_id))
            conn.commit()
            return None
        conn.execute("UPDATE scan_jobs SET status = 'validating', started_at = ? WHERE id = ?", (models.utc_now_iso(), scan_id))
        conn.commit()
        claimed = conn.execute("SELECT * FROM scan_jobs WHERE id = ?", (scan_id,)).fetchone()
        return dict(claimed) if claimed is not None else None
    except Exception:
        conn.rollback()
        raise


def is_cancel_requested(conn: sqlite3.Connection, scan_id: int) -> bool:
    row = conn.execute("SELECT cancel_requested FROM scan_jobs WHERE id = ?", (scan_id,)).fetchone()
    return bool(row and row["cancel_requested"])


def cancel_scan_job(conn: sqlite3.Connection, scan_id: int, *, user_id: int) -> dict[str, Any] | None:
    job = models.get_scan_job_by_id(conn, scan_id, user_id=user_id)
    if job is None:
        return None
    if str(job["status"]) == "queued":
        conn.execute("UPDATE scan_jobs SET cancel_requested = 1, status = 'cancelled', finished_at = ? WHERE id = ? AND user_id = ? AND status = 'queued'", (models.utc_now_iso(), scan_id, user_id))
        conn.commit()
    elif str(job["status"]) in {"validating", "running"}:
        models.request_scan_cancel(conn, scan_id, user_id=user_id)
    return models.get_scan_job_by_id(conn, scan_id, user_id=user_id)


def recover_stale_jobs(conn: sqlite3.Connection) -> int:
    rows = conn.execute("SELECT id FROM scan_jobs WHERE status IN ('validating', 'running')").fetchall()
    now_iso = models.utc_now_iso()
    for row in rows:
        sid = int(row["id"])
        models.upsert_scan_result(conn, scan_id=sid, module="worker_recovery", status="failed", message="Worker restarted while scan was in progress.")
        models.update_scan_job_status(conn, sid, status="failed", finished_at=now_iso)
    return len(rows)
EOF
