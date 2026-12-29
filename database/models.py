cat > database/models.py <<'EOF'
"""Parameterized CRUD functions for all BugHunter SQLite tables."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _clamp_pagination(page: int, per_page: int) -> tuple[int, int, int]:
    safe_page = max(1, int(page))
    safe_per_page = min(100, max(1, int(per_page)))
    return safe_page, safe_per_page, (safe_page - 1) * safe_per_page


def _row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(row) if row is not None else None


def create_user(
    conn: sqlite3.Connection, *, name: str, email: str, password_hash: str, role: str = "researcher"
) -> int:
    cursor = conn.execute(
        "INSERT INTO users (name, email, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)",
        (name.strip(), email.strip().lower(), password_hash, role, utc_now_iso()),
    )
    conn.commit()
    return int(cursor.lastrowid)


def get_user_by_id(conn: sqlite3.Connection, user_id: int) -> dict[str, Any] | None:
    return _row_to_dict(
        conn.execute(
            "SELECT id, name, email, password_hash, role, created_at FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    )


def get_user_by_email(conn: sqlite3.Connection, email: str) -> dict[str, Any] | None:
    return _row_to_dict(
        conn.execute(
            "SELECT id, name, email, password_hash, role, created_at FROM users WHERE email = ?",
            (email.strip().lower(),),
        ).fetchone()
    )


def list_users(
    conn: sqlite3.Connection, *, page: int = 1, per_page: int = 25
) -> tuple[list[dict[str, Any]], int]:
    _, limit, offset = _clamp_pagination(page, per_page)
    total = int(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0])
    rows = conn.execute(
        "SELECT id, name, email, role, created_at FROM users ORDER BY created_at DESC LIMIT ? OFFSET ?",
        (limit, offset),
    ).fetchall()
    return [dict(r) for r in rows], total


def update_user_role(conn: sqlite3.Connection, user_id: int, role: str) -> bool:
    cur = conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
    conn.commit()
    return cur.rowcount > 0


def upsert_program(
    conn: sqlite3.Connection,
    *,
    name: str,
    platform: str,
    program_url: str,
    policy_url: str,
    rate_limit: float = 1.0,
    restrictions: str = "",
    automation_allowed: bool = False,
    policy_hash: str = "",
    verified_at: str | None = None,
) -> int:
    conn.execute(
        """
        INSERT INTO programs (
            name, platform, program_url, policy_url, rate_limit,
            restrictions, automation_allowed, policy_hash, verified_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(platform, program_url) DO UPDATE SET
            name = excluded.name,
            policy_url = excluded.policy_url,
            rate_limit = excluded.rate_limit,
            restrictions = excluded.restrictions,
            automation_allowed = excluded.automation_allowed,
            policy_hash = excluded.policy_hash,
            verified_at = excluded.verified_at
        """,
        (
            name.strip(), platform.strip(), program_url.strip(), policy_url.strip(),
            float(rate_limit), restrictions, 1 if automation_allowed else 0, policy_hash, verified_at,
        ),
    )
    conn.commit()
    row = conn.execute(
        "SELECT id FROM programs WHERE platform = ? AND program_url = ?",
        (platform.strip(), program_url.strip()),
    ).fetchone()
    return int(row["id"])


def get_program_by_id(conn: sqlite3.Connection, program_id: int) -> dict[str, Any] | None:
    return _row_to_dict(conn.execute("SELECT * FROM programs WHERE id = ?", (program_id,)).fetchone())


def list_programs(
    conn: sqlite3.Connection,
    *,
    search: str = "",
    platform: str = "",
    wildcard_only: bool = False,
    stale_only: bool = False,
    stale_hours: int = 24,
    page: int = 1,
    per_page: int = 25,
) -> tuple[list[dict[str, Any]], int]:
    _, limit, offset = _clamp_pagination(page, per_page)
    clauses: list[str] = []
    params: list[Any] = []
    if search.strip():
        clauses.append("(p.name LIKE ? OR p.program_url LIKE ?)")
        like = f"%{search.strip()}%"
        params.extend([like, like])
    if platform.strip():
        clauses.append("p.platform = ?")
        params.append(platform.strip())
    if wildcard_only:
        clauses.append(
            "EXISTS (SELECT 1 FROM program_scopes ws WHERE ws.program_id = p.id AND ws.is_excluded = 0 AND ws.scope_type = 'wildcard')"
        )
    if stale_only:
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=stale_hours)).isoformat()
        clauses.append("(p.verified_at IS NULL OR p.verified_at < ?)")
        params.append(cutoff)
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    total = int(conn.execute(f"SELECT COUNT(*) FROM programs p {where_sql}", params).fetchone()[0])
    rows = conn.execute(
        f"""
        SELECT p.*,
               (SELECT COUNT(*) FROM program_scopes s WHERE s.program_id = p.id AND s.is_excluded = 0) AS scope_count,
               EXISTS (SELECT 1 FROM program_scopes ws WHERE ws.program_id = p.id AND ws.is_excluded = 0 AND ws.scope_type = 'wildcard') AS has_wildcard
        FROM programs p {where_sql}
        ORDER BY p.name ASC LIMIT ? OFFSET ?
        """,
        [*params, limit, offset],
    ).fetchall()
    return [dict(r) for r in rows], total


def replace_program_scopes(conn: sqlite3.Connection, program_id: int, scopes: list[dict[str, Any]]) -> None:
    conn.execute("DELETE FROM program_scopes WHERE program_id = ?", (program_id,))
    conn.executemany(
        "INSERT OR IGNORE INTO program_scopes (program_id, pattern, scope_type, is_excluded) VALUES (?, ?, ?, ?)",
        [(program_id, str(i["pattern"]).strip(), str(i["scope_type"]).strip(), 1 if i.get("is_excluded") else 0) for i in scopes],
    )
    conn.commit()


def get_program_scopes(conn: sqlite3.Connection, program_id: int) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM program_scopes WHERE program_id = ? ORDER BY is_excluded ASC, scope_type ASC, pattern ASC",
        (program_id,),
    ).fetchall()
    return [dict(r) for r in rows]


def create_authorization_record(
    conn: sqlite3.Connection,
    *,
    user_id: int,
    program_id: int,
    target_url: str,
    matched_scope_id: int | None,
    status: str,
    policy_hash: str,
    expires_at: str,
    accepted_at: str | None = None,
) -> int:
    cur = conn.execute(
        """
        INSERT INTO authorization_records (
            user_id, program_id, target_url, matched_scope_id,
            status, policy_hash, accepted_at, expires_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (user_id, program_id, target_url.strip(), matched_scope_id, status, policy_hash, accepted_at or utc_now_iso(), expires_at),
    )
    conn.commit()
    return int(cur.lastrowid)


def get_authorization_by_id(
    conn: sqlite3.Connection, auth_id: int, *, user_id: int | None = None
) -> dict[str, Any] | None:
    if user_id is None:
        row = conn.execute("SELECT * FROM authorization_records WHERE id = ?", (auth_id,)).fetchone()
    else:
        row = conn.execute(
            "SELECT * FROM authorization_records WHERE id = ? AND user_id = ?", (auth_id, user_id)
        ).fetchone()
    return _row_to_dict(row)


def list_authorizations_for_user(
    conn: sqlite3.Connection, user_id: int, *, page: int = 1, per_page: int = 25
) -> tuple[list[dict[str, Any]], int]:
    _, limit, offset = _clamp_pagination(page, per_page)
    total = int(conn.execute("SELECT COUNT(*) FROM authorization_records WHERE user_id = ?", (user_id,)).fetchone()[0])
    rows = conn.execute(
        """
        SELECT a.*, p.name AS program_name, p.platform AS platform
        FROM authorization_records a JOIN programs p ON p.id = a.program_id
        WHERE a.user_id = ? ORDER BY a.accepted_at DESC LIMIT ? OFFSET ?
        """,
        (user_id, limit, offset),
    ).fetchall()
    return [dict(r) for r in rows], total


def create_scan_job(
    conn: sqlite3.Connection,
    *,
    user_id: int,
    authorization_id: int | None,
    target_url: str,
    mode: str,
    status: str = "queued",
) -> int:
    cur = conn.execute(
        "INSERT INTO scan_jobs (user_id, authorization_id, target_url, mode, status, progress, created_at) VALUES (?, ?, ?, ?, ?, 0, ?)",
        (user_id, authorization_id, target_url.strip(), mode, status, utc_now_iso()),
    )
    conn.commit()
    return int(cur.lastrowid)


def get_scan_job_by_id(
    conn: sqlite3.Connection, scan_id: int, *, user_id: int | None = None
) -> dict[str, Any] | None:
    if user_id is None:
        row = conn.execute("SELECT * FROM scan_jobs WHERE id = ?", (scan_id,)).fetchone()
    else:
        row = conn.execute("SELECT * FROM scan_jobs WHERE id = ? AND user_id = ?", (scan_id, user_id)).fetchone()
    return _row_to_dict(row)


def list_scan_jobs_for_user(
    conn: sqlite3.Connection, user_id: int, *, status: str = "", page: int = 1, per_page: int = 25
) -> tuple[list[dict[str, Any]], int]:
    _, limit, offset = _clamp_pagination(page, per_page)
    clauses, params = ["user_id = ?"], [user_id]
    if status.strip():
        clauses.append("status = ?")
        params.append(status.strip())
    where_sql = f"WHERE {' AND '.join(clauses)}"
    total = int(conn.execute(f"SELECT COUNT(*) FROM scan_jobs {where_sql}", params).fetchone()[0])
    rows = conn.execute(
        f"SELECT * FROM scan_jobs {where_sql} ORDER BY created_at DESC LIMIT ? OFFSET ?",
        [*params, limit, offset],
    ).fetchall()
    return [dict(r) for r in rows], total


def update_scan_job_status(
    conn: sqlite3.Connection,
    scan_id: int,
    *,
    status: str,
    progress: int | None = None,
    started_at: str | None = None,
    finished_at: str | None = None,
) -> bool:
    fields, params = ["status = ?"], [status]
    if progress is not None:
        fields.append("progress = ?")
        params.append(max(0, min(100, int(progress))))
    if started_at is not None:
        fields.append("started_at = ?")
        params.append(started_at)
    if finished_at is not None:
        fields.append("finished_at = ?")
        params.append(finished_at)
    params.append(scan_id)
    cur = conn.execute(f"UPDATE scan_jobs SET {', '.join(fields)} WHERE id = ?", params)
    conn.commit()
    return cur.rowcount > 0


def request_scan_cancel(conn: sqlite3.Connection, scan_id: int, *, user_id: int) -> bool:
    cur = conn.execute(
        "UPDATE scan_jobs SET cancel_requested = 1 WHERE id = ? AND user_id = ? AND status IN ('queued', 'validating', 'running')",
        (scan_id, user_id),
    )
    conn.commit()
    return cur.rowcount > 0


def upsert_scan_result(
    conn: sqlite3.Connection,
    *,
    scan_id: int,
    module: str,
    status: str,
    message: str = "",
    data: dict[str, Any] | None = None,
) -> None:
    conn.execute(
        """
        INSERT INTO scan_results (scan_id, module, status, message, data_json)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(scan_id, module) DO UPDATE SET
            status = excluded.status, message = excluded.message, data_json = excluded.data_json
        """,
        (scan_id, module, status, message, json.dumps(data or {}, sort_keys=True)),
    )
    conn.commit()


def list_scan_results_for_scan(conn: sqlite3.Connection, scan_id: int) -> list[dict[str, Any]]:
    rows = conn.execute("SELECT * FROM scan_results WHERE scan_id = ? ORDER BY id ASC", (scan_id,)).fetchall()
    return [dict(r) for r in rows]


def insert_vulnerability(
    conn: sqlite3.Connection,
    *,
    scan_id: int,
    fingerprint: str,
    title: str,
    severity: str,
    vuln_type: str,
    affected_url: str,
    description: str,
    evidence: str = "",
    method: str = "",
    impact: str = "",
    solution: str = "",
    confidence: str = "Medium",
    validation_status: str = "Open",
    module: str = "",
    validation_note: str = "",
) -> bool:
    cur = conn.execute(
        """
        INSERT OR IGNORE INTO vulnerabilities (
            scan_id, fingerprint, title, severity, type, affected_url,
            description, evidence, method, impact, solution, confidence,
            validation_status, module, validation_note, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            scan_id, fingerprint, title, severity, vuln_type, affected_url,
            description, evidence, method, impact, solution, confidence,
            validation_status, module, validation_note, utc_now_iso(),
        ),
    )
    conn.commit()
    return cur.rowcount == 1


def get_vulnerability_by_id(
    conn: sqlite3.Connection, vuln_id: int, *, user_id: int | None = None
) -> dict[str, Any] | None:
    if user_id is None:
        row = conn.execute("SELECT * FROM vulnerabilities WHERE id = ?", (vuln_id,)).fetchone()
    else:
        row = conn.execute(
            "SELECT v.* FROM vulnerabilities v JOIN scan_jobs s ON s.id = v.scan_id WHERE v.id = ? AND s.user_id = ?",
            (vuln_id, user_id),
        ).fetchone()
    return _row_to_dict(row)


def list_vulnerabilities_for_scan(
    conn: sqlite3.Connection,
    scan_id: int,
    *,
    user_id: int | None = None,
    severity: str = "",
    vuln_type: str = "",
    page: int = 1,
    per_page: int = 25,
) -> tuple[list[dict[str, Any]], int]:
    _, limit, offset = _clamp_pagination(page, per_page)
    clauses, params = ["v.scan_id = ?"], [scan_id]
    if user_id is not None:
        clauses.append("s.user_id = ?")
        params.append(user_id)
    if severity.strip():
        clauses.append("v.severity = ?")
        params.append(severity.strip())
    if vuln_type.strip():
        clauses.append("v.type = ?")
        params.append(vuln_type.strip())
    where_sql = f"WHERE {' AND '.join(clauses)}"
    total = int(
        conn.execute(f"SELECT COUNT(*) FROM vulnerabilities v JOIN scan_jobs s ON s.id = v.scan_id {where_sql}", params).fetchone()[0]
    )
    rows = conn.execute(
        f"""
        SELECT v.* FROM vulnerabilities v JOIN scan_jobs s ON s.id = v.scan_id {where_sql}
        ORDER BY CASE v.severity
            WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 WHEN 'Low' THEN 4 ELSE 5
        END ASC, v.id ASC LIMIT ? OFFSET ?
        """,
        [*params, limit, offset],
    ).fetchall()
    return [dict(r) for r in rows], total


def update_vulnerability_validation_status(
    conn: sqlite3.Connection, vuln_id: int, *, user_id: int, validation_status: str, validation_note: str = ""
) -> bool:
    if validation_status == "Confirmed" and not validation_note.strip():
        raise ValueError("Marking a finding Confirmed requires a technical validation note.")
    vuln_type_clause = ", type = 'Confirmed'" if validation_status == "Confirmed" else ""
    cur = conn.execute(
        f"""
        UPDATE vulnerabilities
        SET validation_status = ?, validation_note = ?{vuln_type_clause}
        WHERE id = ? AND scan_id IN (SELECT id FROM scan_jobs WHERE user_id = ?)
        """,
        (validation_status, validation_note.strip(), vuln_id, user_id),
    )
    conn.commit()
    return cur.rowcount > 0


def create_report(conn: sqlite3.Connection, *, scan_id: int, file_path: str, sha256: str) -> int:
    cur = conn.execute(
        "INSERT INTO reports (scan_id, file_path, sha256, created_at) VALUES (?, ?, ?, ?)",
        (scan_id, file_path, sha256, utc_now_iso()),
    )
    conn.commit()
    return int(cur.lastrowid)


def get_report_by_id(
    conn: sqlite3.Connection, report_id: int, *, user_id: int | None = None
) -> dict[str, Any] | None:
    if user_id is None:
        row = conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
    else:
        row = conn.execute(
            "SELECT r.* FROM reports r JOIN scan_jobs s ON s.id = r.scan_id WHERE r.id = ? AND s.user_id = ?",
            (report_id, user_id),
        ).fetchone()
    return _row_to_dict(row)


def list_reports_for_user(
    conn: sqlite3.Connection, user_id: int, *, page: int = 1, per_page: int = 25
) -> tuple[list[dict[str, Any]], int]:
    _, limit, offset = _clamp_pagination(page, per_page)
    total = int(
        conn.execute("SELECT COUNT(*) FROM reports r JOIN scan_jobs s ON s.id = r.scan_id WHERE s.user_id = ?", (user_id,)).fetchone()[0]
    )
    rows = conn.execute(
        """
        SELECT r.*, s.target_url AS target_url, s.status AS scan_status
        FROM reports r JOIN scan_jobs s ON s.id = r.scan_id
        WHERE s.user_id = ? ORDER BY r.created_at DESC LIMIT ? OFFSET ?
        """,
        (user_id, limit, offset),
    ).fetchall()
    return [dict(r) for r in rows], total


def log_activity(
    conn: sqlite3.Connection, *, user_id: int | None, action: str, detail: str = "", ip: str = ""
) -> int:
    cur = conn.execute(
        "INSERT INTO activity_logs (user_id, action, detail, ip, created_at) VALUES (?, ?, ?, ?, ?)",
        (user_id, action.strip(), detail, ip.strip(), utc_now_iso()),
    )
    conn.commit()
    return int(cur.lastrowid)


def list_activity_logs(
    conn: sqlite3.Connection, *, page: int = 1, per_page: int = 25
) -> tuple[list[dict[str, Any]], int]:
    _, limit, offset = _clamp_pagination(page, per_page)
    total = int(conn.execute("SELECT COUNT(*) FROM activity_logs").fetchone()[0])
    rows = conn.execute(
        """
        SELECT a.*, u.email AS user_email
        FROM activity_logs a LEFT JOIN users u ON u.id = a.user_id
        ORDER BY a.created_at DESC LIMIT ? OFFSET ?
        """,
        (limit, offset),
    ).fetchall()
    return [dict(r) for r in rows], total
EOF
