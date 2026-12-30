
"""Authentication blueprint, user loader, password policy, reset flow, and role guards."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import smtplib
import sqlite3
from email.message import EmailMessage
from functools import wraps
from typing import Any, Callable

import click
from flask import (
    Blueprint,
    Flask,
    Response,
    abort,
    current_app,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_login import UserMixin, current_user, login_required, login_user, logout_user
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from werkzeug.security import check_password_hash, generate_password_hash

from database import models
from database.db import get_db, open_connection
from extensions import limiter, login_manager

auth_bp = Blueprint("auth", __name__)
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_DUMMY_PASSWORD_HASH = generate_password_hash("BugHunter-Timing-Dummy-Check-!99", method="scrypt")
_RESET_SALT = "bughunter-password-reset-v1"
_RESET_MAX_AGE_SECONDS = 1800  # 30 minutes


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
        return {
            "id": self.user_id,
            "name": self.name,
            "email": self.email,
            "role": self.role,
            "created_at": self.created_at,
        }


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


def _pw_fingerprint(password_hash: str) -> str:
    """Short hash of the current password hash so reset tokens are single-use."""
    return hashlib.sha256(password_hash.encode("utf-8")).hexdigest()[:16]


def _make_reset_serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(str(current_app.config["SECRET_KEY"]), salt=_RESET_SALT)


def _generate_reset_token(user_row: dict[str, Any]) -> str:
    payload = {
        "uid": int(user_row["id"]),
        "pwh": _pw_fingerprint(str(user_row["password_hash"])),
    }
    return _make_reset_serializer().dumps(payload)


def _send_reset_email(recipient: str, reset_url: str) -> bool:
    """Send reset link over SMTP when configured. Returns True if sent."""
    host = (os.getenv("SMTP_HOST") or "").strip()
    if not host:
        return False
    port = int((os.getenv("SMTP_PORT") or "587").strip())
    username = (os.getenv("SMTP_USER") or "").strip()
    password = (os.getenv("SMTP_PASSWORD") or "").strip()
    sender = (os.getenv("SMTP_FROM") or username or "noreply@bughunter.local").strip()

    msg = EmailMessage()
    msg["Subject"] = "BugHunter Password Reset"
    msg["From"] = sender
    msg["To"] = recipient
    msg.set_content(
        "You requested a password reset for your BugHunter account.\n\n"
        f"Reset link (expires in 30 minutes):\n{reset_url}\n\n"
        "If you did not request this, you can safely ignore this email."
    )
    try:
        if port == 465:
            with smtplib.SMTP_SSL(host, port, timeout=10) as smtp:
                if username and password:
                    smtp.login(username, password)
                smtp.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=10) as smtp:
                smtp.starttls()
                if username and password:
                    smtp.login(username, password)
                smtp.send_message(msg)
        return True
    except Exception:
        current_app.logger.exception("Failed to send password reset email.")
        return False


def admin_required(view: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(view)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        if not current_user.is_authenticated:
            return (
                _api_error(401, "UNAUTHORIZED", "Authentication required.")
                if request.path.startswith("/api/")
                else redirect(url_for("auth.login_page"))
            )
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
    return (
        _api_error(401, "UNAUTHORIZED", "Authentication required.")
        if request.path.startswith("/api/")
        else redirect(url_for("auth.login_page"))
    )


@auth_bp.get("/login")
def login_page() -> Any:
    reset_token = (request.args.get("token") or "").strip()
    if current_user.is_authenticated and not reset_token:
        return redirect(url_for("scans.dashboard_page"))
    tab = (request.args.get("tab") or "").strip().lower()
    if reset_token:
        initial_tab = "reset"
    elif tab in {"register", "forgot"}:
        initial_tab = tab
    else:
        initial_tab = "login"
    return render_template("login.html", initial_tab=initial_tab, reset_token=reset_token)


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
        user_id = models.create_user(
            conn,
            name=name,
            email=email,
            password_hash=generate_password_hash(password, method="scrypt"),
            role="researcher",
        )
    except sqlite3.IntegrityError:
        return _api_error(409, "EMAIL_EXISTS", "An account with this email already exists.")
    models.log_activity(
        conn,
        user_id=user_id,
        action="auth.register",
        detail="Researcher account registered.",
        ip=_client_ip(),
    )
    user = AppUser(models.get_user_by_id(conn, user_id))  # type: ignore[arg-type]
    session.clear()
    session.permanent = True
    login_user(user)
    return jsonify({"user": user.to_public_dict(), "redirect": url_for("scans.dashboard_page")}), 201


@auth_bp.post("/api/auth/login")
@limiter.limit("10 per minute")
def login() -> tuple[Response, int]:
    payload = _json_body()
    email = str(payload.get("email") or "").strip().lower()
    password = str(payload.get("password") or "")
    if not email or not password:
        return _api_error(400, "VALIDATION_ERROR", "Enter both email and password.")
    conn = get_db()
    user_row = models.get_user_by_email(conn, email)
    if user_row is None:
        check_password_hash(_DUMMY_PASSWORD_HASH, password)
        models.log_activity(
            conn,
            user_id=None,
            action="auth.login_failed",
            detail="Failed login attempt (unknown email).",
            ip=_client_ip(),
        )
        return _api_error(401, "INVALID_CREDENTIALS", "Email or password is incorrect.")
    if not check_password_hash(user_row["password_hash"], password):
        models.log_activity(
            conn,
            user_id=int(user_row["id"]),
            action="auth.login_failed",
            detail="Failed login attempt (wrong password).",
            ip=_client_ip(),
        )
        return _api_error(401, "INVALID_CREDENTIALS", "Email or password is incorrect.")
    user = AppUser(user_row)
    session.clear()
    session.permanent = True
    login_user(user)
    models.log_activity(
        conn,
        user_id=user.user_id,
        action="auth.login",
        detail="User signed in.",
        ip=_client_ip(),
    )
    return jsonify({"user": user.to_public_dict(), "redirect": url_for("scans.dashboard_page")}), 200


@auth_bp.post("/api/auth/forgot-password")
@limiter.limit("5 per minute")
def forgot_password() -> tuple[Response, int]:
    payload = _json_body()
    email = str(payload.get("email") or "").strip().lower()
    if not _EMAIL_RE.match(email) or len(email) > 254:
        return _api_error(400, "VALIDATION_ERROR", "Enter a valid email address.")

    # Always return the same generic message to prevent email enumeration.
    smtp_configured = bool((os.getenv("SMTP_HOST") or "").strip())
    generic_message = (
        "If an account with that email exists, a password reset link has been sent."
        if smtp_configured
        else (
            "If an account with that email exists, reset instructions were recorded. "
            "SMTP email is not configured on this server — in local development check "
            "your server terminal or run: flask --app app reset-password --email <your-email>"
        )
    )

    conn = get_db()
    user_row = models.get_user_by_email(conn, email)
    if user_row is not None:
        token = _generate_reset_token(user_row)
        base_url = (os.getenv("PUBLIC_BASE_URL") or request.host_url).rstrip("/")
        reset_url = f"{base_url}/login?token={token}"
        sent = _send_reset_email(str(user_row["email"]), reset_url)
        if not sent and current_app.config.get("APP_ENV") == "development" and not current_app.config.get("IS_VERCEL"):
            current_app.logger.info("Local dev password reset link (expires in 30m): %s", reset_url)
        models.log_activity(
            conn,
            user_id=int(user_row["id"]),
            action="auth.password_reset_requested",
            detail=f"Reset requested (smtp_sent={sent}).",
            ip=_client_ip(),
        )
    else:
        models.log_activity(
            conn,
            user_id=None,
            action="auth.password_reset_requested",
            detail="Reset requested for unknown email.",
            ip=_client_ip(),
        )
    return jsonify({"message": generic_message, "smtp_configured": smtp_configured}), 200


@auth_bp.post("/api/auth/reset-password")
@limiter.limit("5 per minute")
def reset_password() -> tuple[Response, int]:
    payload = _json_body()
    token = str(payload.get("token") or "").strip()
    new_password = str(payload.get("new_password") or "")
    confirm_password = str(payload.get("confirm_password") or "")
    if not token:
        return _api_error(400, "INVALID_TOKEN", "Password reset token is missing.")
    pw_errors = validate_password(new_password)
    if pw_errors:
        return _api_error(400, "WEAK_PASSWORD", " ".join(pw_errors))
    if new_password != confirm_password:
        return _api_error(400, "VALIDATION_ERROR", "Passwords do not match.")

    try:
        data = _make_reset_serializer().loads(token, max_age=_RESET_MAX_AGE_SECONDS)
    except SignatureExpired:
        return _api_error(400, "TOKEN_EXPIRED", "This reset link has expired. Request a new one.")
    except BadSignature:
        return _api_error(400, "INVALID_TOKEN", "This reset link is invalid.")

    if not isinstance(data, dict) or "uid" not in data or "pwh" not in data:
        return _api_error(400, "INVALID_TOKEN", "This reset link is invalid.")

    conn = get_db()
    user_row = models.get_user_by_id(conn, int(data["uid"]))
    if user_row is None:
        return _api_error(400, "INVALID_TOKEN", "This reset link is invalid.")
    if not hmac.compare_digest(str(data["pwh"]), _pw_fingerprint(str(user_row["password_hash"]))):
        return _api_error(400, "TOKEN_USED", "This reset link has already been used. Request a new one.")

    conn.execute(
        "UPDATE users SET password_hash = ? WHERE id = ?",
        (generate_password_hash(new_password, method="scrypt"), int(user_row["id"])),
    )
    conn.commit()
    logout_user()
    session.clear()
    models.log_activity(
        conn,
        user_id=int(user_row["id"]),
        action="auth.password_reset_completed",
        detail="Password reset via signed token.",
        ip=_client_ip(),
    )
    return jsonify({"message": "Password updated successfully. You can now log in."}), 200


@auth_bp.post("/api/auth/logout")
@login_required
def logout() -> tuple[Response, int]:
    models.log_activity(
        get_db(),
        user_id=current_user.user_id,
        action="auth.logout",
        detail="User signed out.",
        ip=_client_ip(),
    )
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
            user_id = models.create_user(
                conn,
                name=name.strip(),
                email=normalized_email,
                password_hash=generate_password_hash(password, method="scrypt"),
                role="admin",
            )
            models.log_activity(
                conn,
                user_id=user_id,
                action="auth.admin_created",
                detail="Admin account created via CLI.",
                ip="cli",
            )
        finally:
            conn.close()
        click.echo(f"Admin user created (id={user_id}, email={normalized_email}).")

    @app.cli.command("reset-password")
    @click.option("--email", prompt="Account email")
    @click.option("--password", prompt="New password", hide_input=True, confirmation_prompt=True)
    def reset_password_command(email: str, password: str) -> None:
        normalized_email = email.strip().lower()
        pw_errors = validate_password(password)
        if pw_errors:
            raise click.ClickException(" ".join(pw_errors))
        conn = open_connection(app.config["DATABASE_PATH"])
        try:
            user_row = models.get_user_by_email(conn, normalized_email)
            if user_row is None:
                raise click.ClickException("No account found with that email.")
            conn.execute(
                "UPDATE users SET password_hash = ? WHERE id = ?",
                (generate_password_hash(password, method="scrypt"), int(user_row["id"])),
            )
            conn.commit()
            models.log_activity(
                conn,
                user_id=int(user_row["id"]),
                action="auth.password_reset_cli",
                detail="Password reset via CLI.",
                ip="cli",
            )
        finally:
            conn.close()
        click.echo(f"Password updated for {normalized_email}.")
