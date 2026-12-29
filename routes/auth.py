cat > routes/auth.py <<'EOF'
"""Authentication blueprint, user loader, password policy, and role guards."""

from __future__ import annotations

import re
import sqlite3
from functools import wraps
from typing import Any, Callable

import click
from flask import Blueprint, Flask, Response, abort, jsonify, redirect, render_template, request, session, url_for
from flask_login import UserMixin, current_user, login_required, login_user, logout_user
from werkzeug.security import check_password_hash, generate_password_hash

from database import models
from database.db import get_db, open_connection
from extensions import limiter, login_manager

auth_bp = Blueprint("auth", __name__)
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_DUMMY_PASSWORD_HASH = generate_password_hash("BugHunter-Timing-Dummy-Check-!99", method="scrypt")


class AppUser(UserMixin):
    def __init__(self, row: dict[str, Any]) -> None:
        self.id = str(row["id"])
        self.user_id = int(row["id"])
        self.name = str(row["name"])
        self.email = str(row["email"])
        self.role = str(row["role"])
        self.created_at = str(row["created_at"])

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    def to_public_dict(self) -> dict[str, Any]:
        return {"id": self.user_id, "name": self.name, "email": self.email, "role": self.role, "created_at": self.created_at}


def validate_password(password: str) -> list[str]:
    errors: list[str] = []
    if len(password) < 12:
        errors.append("Password must be at least 12 characters long.")
    if not re.search(r"[A-Z]", password):
        errors.append("Password must include at least one uppercase letter.")
    if not re.search(r"[a-z]", password):
        errors.append("Password must include at least one lowercase letter.")
    if not re.search(r"\d", password):
        errors.append("Password must include at least one number.")
    if not re.search(r"[^A-Za-z0-9]", password):
        errors.append("Password must include at least one special character.")
    return errors


def _api_error(status: int, code: str, message: str) -> tuple[Response, int]:
    return jsonify({"error": {"code": code, "message": message}}), status


def _client_ip() -> str:
    return (request.remote_addr or "").strip()


def _json_body() -> dict[str, Any]:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def admin_required(view: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(view)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        if not current_user.is_authenticated:
            return _api_error(401, "UNAUTHORIZED", "Authentication required.") if request.path.startswith("/api/") else redirect(url_for("auth.login_page"))
        if getattr(current_user, "role", None) != "admin":
            if request.path.startswith("/api/"):
                return _api_error(403, "FORBIDDEN", "Administrator access required.")
            abort(403)
        return view(*args, **kwargs)
    return wrapped


@login_manager.user_loader
def load_user(user_id: str) -> AppUser | None:
    try:
        numeric_id = int(user_id)
    except (TypeError, ValueError):
        return None
    row = models.get_user_by_id(get_db(), numeric_id)
    return AppUser(row) if row is not None else None


@login_manager.unauthorized_handler
def handle_unauthorized() -> Any:
    return _api_error(401, "UNAUTHORIZED", "Authentication required.") if request.path.startswith("/api/") else redirect(url_for("auth.login_page"))


@auth_bp.get("/login")
def login_page() -> Any:
    if current_user.is_authenticated:
        return redirect(url_for("scans.dashboard_page"))
    return render_template("login.html", initial_tab="register" if request.args.get("tab") == "register" else "login")


@auth_bp.post("/api/auth/register")
@limiter.limit("5 per minute")
def register() -> tuple[Response, int]:
    payload = _json_body()
    name = str(payload.get("name") or "").strip()
    email = str(payload.get("email") or "").strip().lower()
    password = str(payload.get("password") or "")
    confirm_password = str(payload.get("confirm_password") or "")
    if len(name) < 2 or len(name) > 80:
        return _api_error(400, "VALIDATION_ERROR", "Name must be between 2 and 80 characters.")
    if not _EMAIL_RE.match(email) or len(email) > 254:
        return _api_error(400, "VALIDATION_ERROR", "Enter a valid email address.")
    if not bool(payload.get("authorized_use_accepted")):
        return _api_error(400, "VALIDATION_ERROR", "You must agree to test only authorized targets.")
    pw_errors = validate_password(password)
    if pw_errors:
        return _api_error(400, "WEAK_PASSWORD", " ".join(pw_errors))
    if password != confirm_password:
        return _api_error(400, "VALIDATION_ERROR", "Passwords do not match.")
    conn = get_db()
    if models.get_user_by_email(conn, email) is not None:
        return _api_error(409, "EMAIL_EXISTS", "An account with this email already exists.")
    try:
        user_id = models.create_user(conn, name=name, email=email, password_hash=generate_password_hash(password, method="scrypt"), role="researcher")
    except sqlite3.IntegrityError:
        return _api_error(409, "EMAIL_EXISTS", "An account with this email already exists.")
    models.log_activity(conn, user_id=user_id, action="auth.register", detail="Researcher account registered.", ip=_client_ip())
    user = AppUser(models.get_user_by_id(conn, user_id))  # type: ignore[arg-type]
    session.clear()
    session.permanent = True
    login_user(user)
    return jsonify({"user": user.to_public_dict()}), 201


@auth_bp.post("/api/auth/login")
@limiter.limit("10 per minute")
def login() -> tuple[Response, int]:
    payload = _json_body()
    email = str(payload.get("email") or "").strip().lower()
    password = str(payload.get("password") or "")
    conn = get_db()
    user_row = models.get_user_by_email(conn, email) if email else None
    if user_row is None:
        check_password_hash(_DUMMY_PASSWORD_HASH, password or "invalid")
        models.log_activity(conn, user_id=None, action="auth.login_failed", detail="Failed login attempt (unknown email).", ip=_client_ip())
        return _api_error(401, "INVALID_CREDENTIALS", "Email or password is incorrect.")
    if not check_password_hash(user_row["password_hash"], password):
        models.log_activity(conn, user_id=int(user_row["id"]), action="auth.login_failed", detail="Failed login attempt (wrong password).", ip=_client_ip())
        return _api_error(401, "INVALID_CREDENTIALS", "Email or password is incorrect.")
    user = AppUser(user_row)
    session.clear()
    session.permanent = True
    login_user(user)
    models.log_activity(conn, user_id=user.user_id, action="auth.login", detail="User signed in.", ip=_client_ip())
    return jsonify({"user": user.to_public_dict()}), 200


@auth_bp.post("/api/auth/logout")
@login_required
def logout() -> tuple[Response, int]:
    models.log_activity(get_db(), user_id=current_user.user_id, action="auth.logout", detail="User signed out.", ip=_client_ip())
    logout_user()
    session.clear()
    return jsonify({"message": "Signed out."}), 200


def register_auth_cli(app: Flask) -> None:
    @app.cli.command("create-admin")
    @click.option("--name", prompt="Admin full name")
    @click.option("--email", prompt="Admin email")
    @click.option("--password", prompt=True, hide_input=True, confirmation_prompt=True)
    def create_admin_command(name: str, email: str, password: str) -> None:
        normalized_email = email.strip().lower()
        if not _EMAIL_RE.match(normalized_email):
            raise click.ClickException("Invalid email address.")
        pw_errors = validate_password(password)
        if pw_errors:
            raise click.ClickException(" ".join(pw_errors))
        conn = open_connection(app.config["DATABASE_PATH"])
        try:
            if models.get_user_by_email(conn, normalized_email) is not None:
                raise click.ClickException("A user with this email already exists.")
            user_id = models.create_user(conn, name=name.strip(), email=normalized_email, password_hash=generate_password_hash(password, method="scrypt"), role="admin")
            models.log_activity(conn, user_id=user_id, action="auth.admin_created", detail="Admin account created via CLI.", ip="cli")
        finally:
            conn.close()
        click.echo(f"Admin user created (id={user_id}, email={normalized_email}).")
EOF
