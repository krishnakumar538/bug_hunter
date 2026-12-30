"""Database connection management (PostgreSQL via DATABASE_URL, or SQLite locally)."""

from __future__ import annotations

import os
import re
import sqlite3
from pathlib import Path
from typing import Any, Iterable, Sequence
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import click
from flask import Flask, current_app, g, has_app_context

SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"
_INSERT_OR_IGNORE_RE = re.compile(r"^\s*INSERT\s+OR\s+IGNORE\s+INTO\s+", re.IGNORECASE)


def _normalize_pg_url(raw_url: str) -> str:
    url = raw_url.strip()
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://") :]
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    if "sslmode" not in query and host not in {"localhost", "127.0.0.1", "::1"}:
        query["sslmode"] = "require"
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))


def _resolve_postgres_dsn(db_path: str | Path | None = None) -> str | None:
    if db_path is not None:
        raw = str(db_path).strip()
        if raw.startswith(("postgres://", "postgresql://")):
            return _normalize_pg_url(raw)
    if has_app_context():
        if current_app.config.get("TESTING"):
            return None
        cfg_url = str(current_app.config.get("DATABASE_URL") or "").strip()
        if cfg_url.startswith(("postgres://", "postgresql://")):
            return _normalize_pg_url(cfg_url)
    env_name = (os.getenv("APP_ENV") or "").strip().lower()
    if env_name != "testing":
        env_url = (os.getenv("DATABASE_URL") or "").strip()
        if env_url.startswith(("postgres://", "postgresql://")):
            return _normalize_pg_url(env_url)
    return None


def _translate_sql(sql: str, *, escape_percent: bool, want_returning: bool) -> str:
    stripped = sql.strip().rstrip(";").strip()
    is_ignore = bool(_INSERT_OR_IGNORE_RE.match(stripped))
    if is_ignore:
        stripped = _INSERT_OR_IGNORE_RE.sub("INSERT INTO ", stripped, count=1)

    out: list[str] = []
    in_single = False
    i = 0
    n = len(stripped)
    while i < n:
        ch = stripped[i]
        if ch == "'":
            out.append(ch)
            if in_single and i + 1 < n and stripped[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            in_single = not in_single
        elif ch == "?" and not in_single:
            out.append("%s")
        elif ch == "%" and escape_percent:
            out.append("%%")
        else:
            out.append(ch)
        i += 1
    translated = "".join(out)
    upper = translated.upper()

    if is_ignore and "ON CONFLICT" not in upper:
        translated = f"{translated} ON CONFLICT DO NOTHING"
        upper = translated.upper()
    if (
        want_returning
        and not is_ignore
        and upper.startswith("INSERT INTO ")
        and "RETURNING " not in upper
        and "ON CONFLICT DO NOTHING" not in upper
    ):
        translated = f"{translated} RETURNING id"
    return translated


class CompatRow(dict):
    """Row supporting both column-name (row['id']) and index (row[0]) access."""

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, int):
            return list(self.values())[key]
        return super().__getitem__(key)


class CompatCursor:
    def __init__(
        self,
        raw_cursor: Any,
        *,
        prefetched_row: dict[str, Any] | None = None,
        lastrowid: int | None = None,
    ) -> None:
        self._cur = raw_cursor
        self._prefetched = prefetched_row
        self.lastrowid = lastrowid

    @property
    def rowcount(self) -> int:
        return int(getattr(self._cur, "rowcount", -1))

    def fetchone(self) -> CompatRow | None:
        if self._prefetched is not None:
            row = self._prefetched
            self._prefetched = None
            return CompatRow(row)
        row = self._cur.fetchone()
        return CompatRow(row) if row is not None else None

    def fetchall(self) -> list[CompatRow]:
        rows = self._cur.fetchall()
        return [CompatRow(r) for r in rows]


class PostgresCompatConnection:
    """Thin psycopg 3 wrapper matching BugHunter's sqlite3 connection interface."""

    def __init__(self, dsn: str) -> None:
        import psycopg
        from psycopg.rows import dict_row

        # prepare_threshold=None is required for Supabase Transaction Pooler (port 6543).
        self._conn = psycopg.connect(
            dsn,
            row_factory=dict_row,
            prepare_threshold=None,
            connect_timeout=10,
        )

    def execute(self, sql: str, params: Sequence[Any] | None = None) -> CompatCursor:
        stripped = sql.strip()
        if stripped.upper().startswith("PRAGMA "):
            return CompatCursor(_NoopCursor())

        has_params = params is not None and len(params) > 0
        translated = _translate_sql(stripped, escape_percent=has_params, want_returning=True)
        cur = self._conn.cursor()
        if has_params:
            cur.execute(translated, tuple(params))
        else:
            cur.execute(translated)

        lastrowid: int | None = None
        prefetched: dict[str, Any] | None = None
        if translated.upper().endswith("RETURNING ID"):
            row = cur.fetchone()
            if row is not None:
                prefetched = dict(row)
                if "id" in row and row["id"] is not None:
                    lastrowid = int(row["id"])
        return CompatCursor(cur, prefetched_row=prefetched, lastrowid=lastrowid)

    def executemany(self, sql: str, seq_of_params: Iterable[Sequence[Any]]) -> CompatCursor:
        items = [tuple(p) for p in seq_of_params]
        cur = self._conn.cursor()
        if not items:
            return CompatCursor(cur)
        translated = _translate_sql(sql, escape_percent=True, want_returning=False)
        cur.executemany(translated, items)
        return CompatCursor(cur)

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def close(self) -> None:
        self._conn.close()


class _NoopCursor:
    rowcount = 0

    def fetchone(self) -> None:
        return None

    def fetchall(self) -> list[Any]:
        return []


def open_connection(db_path: str | Path) -> Any:
    dsn = _resolve_postgres_dsn(db_path)
    if dsn:
        return PostgresCompatConnection(dsn)
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    return conn


def get_db() -> Any:
    if "db" not in g:
        target = current_app.config.get("DATABASE_URL") or current_app.config["DATABASE_PATH"]
        g.db = open_connection(target)
    return g.db


def close_db(exc: BaseException | None = None) -> None:
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db(db_path: str | Path) -> None:
    # Schema for Supabase PostgreSQL is managed via migrations; skip SQLite DDL.
    if _resolve_postgres_dsn(db_path):
        return
    schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
    conn = open_connection(db_path)
    try:
        conn.executescript(schema_sql)
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.commit()
    finally:
        conn.close()


def check_db_health(db_path: str | Path) -> bool:
    dsn = _resolve_postgres_dsn(db_path)
    if dsn:
        try:
            conn = PostgresCompatConnection(dsn)
            try:
                row = conn.execute("SELECT 1 FROM public.users LIMIT 1").fetchone()
                # Empty table returns None, which is still healthy.
                return row is None or row is not None
            finally:
                conn.close()
        except Exception:
            return False
    try:
        conn = open_connection(db_path)
        try:
            row = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'users' LIMIT 1"
            ).fetchone()
            return row is not None
        finally:
            conn.close()
    except sqlite3.Error:
        return False


def backup_database(source_path: str | Path, dest_path: str | Path) -> Path:
    if _resolve_postgres_dsn(source_path):
        raise RuntimeError("Use Supabase Backups or pg_dump for PostgreSQL databases.")
    src = Path(source_path).resolve()
    dst = Path(dest_path).resolve()
    if not src.exists():
        raise FileNotFoundError(f"Source database not found: {src}")
    if src == dst:
        raise ValueError("Backup destination must differ from the live database path.")

    dst.parent.mkdir(parents=True, exist_ok=True)
    src_conn = open_connection(src)
    dst_conn = sqlite3.connect(str(dst), timeout=5.0)
    try:
        src_conn.backup(dst_conn)
        result = dst_conn.execute("PRAGMA integrity_check;").fetchone()
        if not result or result[0] != "ok":
            raise RuntimeError(f"Backup integrity check failed: {result}")
    finally:
        dst_conn.close()
        src_conn.close()
    return dst


def restore_database(backup_path: str | Path, target_path: str | Path) -> Path:
    if _resolve_postgres_dsn(target_path):
        raise RuntimeError("Use Supabase Restore or psql for PostgreSQL databases.")
    src = Path(backup_path).resolve()
    dst = Path(target_path).resolve()
    if not src.exists():
        raise FileNotFoundError(f"Backup file not found: {src}")
    if src == dst:
        raise ValueError("Restore source must differ from the target database path.")

    check_conn = sqlite3.connect(str(src), timeout=5.0)
    try:
        result = check_conn.execute("PRAGMA integrity_check;").fetchone()
        if not result or result[0] != "ok":
            raise RuntimeError(f"Backup failed integrity check: {result}")
    finally:
        check_conn.close()

    dst.parent.mkdir(parents=True, exist_ok=True)
    src_conn = sqlite3.connect(str(src), timeout=5.0)
    dst_conn = sqlite3.connect(str(dst), timeout=5.0)
    try:
        src_conn.backup(dst_conn)
        dst_conn.execute("PRAGMA journal_mode = WAL;")
        dst_conn.execute("PRAGMA foreign_keys = ON;")
        dst_conn.commit()
    finally:
        dst_conn.close()
        src_conn.close()
    return dst


def _register_cli(app: Flask) -> None:
    @app.cli.command("init-db")
    def init_db_command() -> None:
        init_db(app.config["DATABASE_PATH"])
        click.echo("Initialized BugHunter database schema.")

    @app.cli.command("backup-db")
    @click.option("--dest", required=True, help="Destination file path for the backup.")
    def backup_db_command(dest: str) -> None:
        saved = backup_database(app.config["DATABASE_PATH"], dest)
        click.echo(f"Backup verified and saved to: {saved}")

    @app.cli.command("restore-db")
    @click.option("--src", required=True, help="Backup file path to restore from.")
    def restore_db_command(src: str) -> None:
        restored = restore_database(src, app.config["DATABASE_PATH"])
        click.echo(f"Database restored successfully to: {restored}")


def init_db_app(app: Flask) -> None:
    app.teardown_appcontext(close_db)
    _register_cli(app)
