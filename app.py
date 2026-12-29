"""BugHunter Flask application factory, extensions, logging, DB, and errors."""

from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from flask import Flask, Response, jsonify, render_template, request
from flask_wtf.csrf import CSRFError
from werkzeug.exceptions import HTTPException

from config import build_config, collect_secrets_for_redaction
from database.db import check_db_health, init_db, init_db_app
from extensions import csrf, limiter, login_manager
from routes.auth import auth_bp, register_auth_cli
from routes.authorization import authorization_bp
from routes.findings import findings_bp                                                                                                                                                                                                    
from routes.programs import programs_bp                                                                                                                                                                                                    
from routes.reports import reports_bp                                                                                                                                                                                                      
from routes.scans import scans_bp                                                                                                                                                                                                          
from routes.settings import settings_bp                                                                                                                                                                                                    
                                                                                                                                                                                                                                           
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)                                                                                                                                                                
                                                                                                                                                                                                                                           
_ERROR_MESSAGES: dict[int, tuple[str, str]] = {                                                                                                                                                                                            
    400: ("Bad request", "The request could not be processed. Check your input and try again."),                                                                                                                                           
    401: ("Authentication required", "Please log in to continue."),                                                                                                                                                                        
    403: ("Access denied", "You do not have permission to view this resource."),
    404: ("Page not found", "The page or resource you requested does not exist."),
    405: ("Method not allowed", "This HTTP method is not supported for this endpoint."),
    429: ("Too many requests", "Rate limit exceeded. Please wait briefly and try again."),
    500: ("Server error", "An unexpected error occurred. No internal details were exposed."),
}


class SecretRedactionFilter(logging.Filter):
    def __init__(self, secrets_to_redact: list[str]) -> None:
        super().__init__()
        self._secrets = [s for s in secrets_to_redact if s]

    def redact(self, text: str) -> str:
        sanitized = _BEARER_RE.sub(r"\1[REDACTED]", text)
        for secret in self._secrets:
            if secret in sanitized:
                sanitized = sanitized.replace(secret, "[REDACTED]")
        return sanitized

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # pragma: no cover
            return True
        redacted = self.redact(message)
        if redacted != message:
            record.msg = redacted
            record.args = ()
        return True


def _ensure_runtime_dirs(app: Flask) -> None:
    Path(app.config["DATABASE_PATH"]).parent.mkdir(parents=True, exist_ok=True)
    Path(app.config["REPORTS_DIR"]).mkdir(parents=True, exist_ok=True)
    Path(app.config["LOG_DIR"]).mkdir(parents=True, exist_ok=True)


def configure_logging(app: Flask) -> None:
    level_name = str(app.config.get("LOG_LEVEL", "INFO")).upper()
    level = getattr(logging, level_name, logging.INFO)
    formatter = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%SZ",
    )
    redaction_filter = SecretRedactionFilter(collect_secrets_for_redaction(app.config))

    app.logger.setLevel(level)
    app.logger.propagate = False
    existing_names = {h.get_name() for h in app.logger.handlers}

    if "bughunter_console" not in existing_names:
        console_handler = logging.StreamHandler()
        console_handler.set_name("bughunter_console")
        console_handler.setLevel(level)
        console_handler.setFormatter(formatter)
        console_handler.addFilter(redaction_filter)
        app.logger.addHandler(console_handler)

    if not app.config.get("TESTING") and "bughunter_file" not in existing_names:
        log_file = Path(app.config["LOG_DIR"]) / "bughunter.log"
        file_handler = RotatingFileHandler(
            log_file, maxBytes=5 * 1024 * 1024, backupCount=5, encoding="utf-8"
        )
        file_handler.set_name("bughunter_file")
        file_handler.setLevel(level)
        file_handler.setFormatter(formatter)
        file_handler.addFilter(redaction_filter)
        app.logger.addHandler(file_handler)

    if app.config.get("EPHEMERAL_SECRET_KEY"):
        app.logger.warning(
            "SECRET_KEY is missing or weak; generated a temporary key for development."
        )


def _is_api_request() -> bool:
    return request.path.startswith("/api/")


def _json_error(status_code: int, code: str, message: str) -> tuple[Response, int]:
    return jsonify({"error": {"code": code, "message": message}}), status_code


def _register_error_handlers(app: Flask) -> None:
    def handle_csrf_error(exc: CSRFError) -> tuple[Response | str, int]:
        message = "Invalid or missing CSRF token. Refresh the page and try again."
        if _is_api_request():
            return _json_error(400, "CSRF_ERROR", message)
        return (
            render_template("error.html", code=400, title="Security check failed", message=message),
            400,
        )

    def handle_http_error(exc: HTTPException) -> tuple[Response | str, int]:
        status_code = exc.code or 500
        title, default_message = _ERROR_MESSAGES.get(
            status_code,
            ("Request error", "The request could not be completed."),
        )
        code_slug = title.upper().replace(" ", "_")
        if _is_api_request():
            return _json_error(status_code, code_slug, default_message)
        return (
            render_template("error.html", code=status_code, title=title, message=default_message),
            status_code,
        )

    def handle_unexpected_error(exc: Exception) -> tuple[Response | str, int]:
        app.logger.exception("Unhandled exception on %s %s", request.method, request.path)
        title, message = _ERROR_MESSAGES[500]
        if _is_api_request():
            return _json_error(500, "INTERNAL_SERVER_ERROR", message)
        return (
            render_template("error.html", code=500, title=title, message=message),
            500,
        )

    app.register_error_handler(CSRFError, handle_csrf_error)
    for status_code in (400, 401, 403, 404, 405, 429, 500):
        app.register_error_handler(status_code, handle_http_error)
    app.register_error_handler(Exception, handle_unexpected_error)


def _register_security_headers(app: Flask) -> None:
    @app.after_request
    def apply_security_headers(response: Response) -> Response:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            (
                "default-src 'self'; "
                "style-src 'self'; "
                "script-src 'self'; "
                "img-src 'self' data:; "
                "font-src 'self'; "
                "object-src 'none'; "
                "base-uri 'self'; "
                "frame-ancestors 'none'"
            ),
        )
        if app.config.get("APP_ENV") == "production":
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        return response


def _register_core_routes(app: Flask) -> None:
    @app.get("/health")
    def health() -> tuple[Response, int]:
        db_ok = check_db_health(app.config["DATABASE_PATH"])
        status_code = 200 if db_ok else 503
        return (
            jsonify(
                {
                    "status": "ok" if db_ok else "degraded",
                    "app": app.config["APP_NAME"],
                    "env": app.config["APP_ENV"],
                    "database": "ok" if db_ok else "unavailable",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                }
            ),
            status_code,
        )

    @app.get("/")
    def index() -> str:
        return render_template("index.html", env_name=app.config["APP_ENV"])


def create_app(
    env_name: str | None = None,
    config_overrides: dict[str, Any] | None = None,
) -> Flask:
    cfg = build_config(env_name=env_name, overrides=config_overrides)
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config.update(cfg)

    _ensure_runtime_dirs(app)
    configure_logging(app)
    init_db(app.config["DATABASE_PATH"])
    init_db_app(app)

    login_manager.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    app.register_blueprint(auth_bp)
    app.register_blueprint(programs_bp)
    app.register_blueprint(authorization_bp)
    app.register_blueprint(scans_bp)
    app.register_blueprint(findings_bp)
    app.register_blueprint(reports_bp)
    app.register_blueprint(settings_bp)
    register_auth_cli(app)

    _register_security_headers(app)
    _register_error_handlers(app)
    _register_core_routes(app)

    app.logger.info("BugHunter initialized (env=%s)", app.config["APP_ENV"])
    return app


app = create_app()
