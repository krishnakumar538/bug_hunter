cat > database/db.py <<'EOF'
"""SQLite connection management, schema initialization, and safe backups."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import click
from flask import Flask, current_app, g

SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"


def open_connection(db_path: str | Path) -> sqlite3.Connection:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    return conn


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = open_connection(current_app.config["DATABASE_PATH"])
    return g.db


def close_db(exc: BaseException | None = None) -> None:
    conn: sqlite3.Connection | None = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db(db_path: str | Path) -> None:
    schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
    conn = open_connection(db_path)
    try:
        conn.executescript(schema_sql)
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.commit()
    finally:
        conn.close()


def check_db_health(db_path: str | Path) -> bool:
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
EOF
