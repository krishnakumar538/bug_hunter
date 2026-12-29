
"""Environment-based configuration for BugHunter.

Enforces production safety guardrails (such as refusing LAB_TARGETS and
weak SECRET_KEY values when APP_ENV=production). On Vercel serverless,
runtime storage paths automatically default to /tmp/bughunter.
"""

from __future__ import annotations

import os
import secrets
from datetime import timedelta
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env", override=False)

VALID_ENVS = frozenset({"development", "testing", "production"})
_PLACEHOLDER_PREFIXES = ("replace-with", "change-me", "your-", "example", "placeholder")
_MIN_SECRET_LENGTH = 32
_VERCEL_TMP_ROOT = Path("/tmp/bughunter")


def _is_vercel() -> bool:
    return bool((os.getenv("VERCEL") or "").strip())


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None or value.strip() == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(value: str | None, default: int, minimum: int = 1) -> int:
    if value is None or value.strip() == "":
        return default
    try:
        parsed = int(value.strip())
    except ValueError as exc:
        raise ValueError(f"Expected integer setting, got {value!r}.") from exc
    if parsed < minimum:
        raise ValueError(f"Setting must be >= {minimum}, got {parsed}.")
    return parsed


def _parse_float(value: str | None, default: float, minimum: float = 0.1) -> float:
    if value is None or value.strip() == "":
        return default
    try:
        parsed = float(value.strip())
    except ValueError as exc:
        raise ValueError(f"Expected numeric setting, got {value!r}.") from exc
    if parsed < minimum:
        raise ValueError(f"Setting must be >= {minimum}, got {parsed}.")
    return parsed


def _parse_csv(value: str | None) -> tuple[str, ...]:
    if not value:
        return ()
    items = [item.strip() for item in value.split(",")]
    return tuple(item for item in items if item)


def _resolve_path(raw: str | None, default_relative: str, *, is_vercel: bool = False) -> Path:
    candidate = Path((raw or default_relative).strip())
    if not candidate.is_absolute():
        base = _VERCEL_TMP_ROOT if is_vercel else BASE_DIR
        candidate = base / candidate
    return candidate.resolve()


def _is_weak_secret(secret: str) -> bool:
    if len(secret) < _MIN_SECRET_LENGTH:
        return True
    lowered = secret.lower()
    return any(lowered.startswith(prefix) for prefix in _PLACEHOLDER_PREFIXES)


def get_integration_status(config: dict[str, Any]) -> dict[str, str]:
    """Return safe Configured/Missing labels without exposing secret values."""
    return {
        "SECRET_KEY": "Configured" if bool(config.get("SECRET_KEY")) else "Missing",
        "ZAP_API_KEY": "Configured" if bool(config.get("ZAP_API_KEY")) else "Missing",
        "AI_API_KEY": "Configured" if bool(config.get("AI_API_KEY")) else "Missing",
        "HACKERONE_API_TOKEN": (
            "Configured" if bool(config.get("HACKERONE_API_TOKEN")) else "Missing"
        ),
        "BUGCROWD_API_TOKEN": (
            "Configured" if bool(config.get("BUGCROWD_API_TOKEN")) else "Missing"
        ),
    }


def collect_secrets_for_redaction(config: dict[str, Any]) -> list[str]:
    """Collect non-trivial secret values that must never appear in logs."""
    keys = (
        "SECRET_KEY",
        "ZAP_API_KEY",
        "AI_API_KEY",
        "HACKERONE_API_TOKEN",
        "BUGCROWD_API_TOKEN",
    )
    secrets_list: list[str] = []
    for key in keys:
        value = config.get(key)
        if isinstance(value, str) and len(value) >= 6:
            secrets_list.append(value)
    return secrets_list


def build_config(
    env_name: str | None = None,
    overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build and validate a Flask configuration dictionary from environment."""
    is_vercel = _is_vercel()
    resolved_env = (env_name or os.getenv("APP_ENV") or "development").strip().lower()
    if resolved_env not in VALID_ENVS:
        raise ValueError(
            f"Invalid APP_ENV {resolved_env!r}. Must be one of: {sorted(VALID_ENVS)}."
        )

    raw_secret = (os.getenv("SECRET_KEY") or "").strip()
    lab_targets = _parse_csv(os.getenv("LAB_TARGETS"))
    ephemeral_secret = False

    if resolved_env == "production":
        if lab_targets:
            raise ValueError(
                "LAB_TARGETS is strictly forbidden when APP_ENV=production."
            )
        if not raw_secret or _is_weak_secret(raw_secret):
            raise ValueError(
                "A strong SECRET_KEY (>= 32 chars, non-placeholder) is required in production."
            )
        secret_key = raw_secret
    elif resolved_env == "testing":
        secret_key = raw_secret if raw_secret else secrets.token_hex(32)
    else:
        if not raw_secret or _is_weak_secret(raw_secret):
            secret_key = secrets.token_hex(32)
            ephemeral_secret = True
        else:
            secret_key = raw_secret

    cfg: dict[str, Any] = {
        "APP_NAME": "BugHunter",
        "APP_ENV": resolved_env,
        "IS_VERCEL": is_vercel,
        "DEBUG": resolved_env == "development" and not is_vercel,
        "TESTING": resolved_env == "testing",
        "SECRET_KEY": secret_key,
        "EPHEMERAL_SECRET_KEY": ephemeral_secret,
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
        "SESSION_COOKIE_SECURE": resolved_env == "production" or is_vercel,
        "PERMANENT_SESSION_LIFETIME": timedelta(hours=8),
        "WTF_CSRF_TIME_LIMIT": 3600,
        "WTF_CSRF_ENABLED": True,
        "RATELIMIT_STORAGE_URI": (os.getenv("RATELIMIT_STORAGE_URI") or "memory://").strip(),
        "RATELIMIT_ENABLED": (
            resolved_env != "testing"
            or _parse_bool(os.getenv("RATELIMIT_ENABLED"), default=False)
        ),
        "RATELIMIT_HEADERS_ENABLED": True,
        "MAX_CONTENT_LENGTH": 1 * 1024 * 1024,
        "BASE_DIR": str(BASE_DIR),
        "DATABASE_PATH": str(
            _resolve_path(os.getenv("DATABASE_PATH"), "instance/bughunter.db", is_vercel=is_vercel)
        ),
        "REPORTS_DIR": str(
            _resolve_path(os.getenv("REPORTS_DIR"), "reports_output", is_vercel=is_vercel)
        ),
        "LOG_DIR": str(
            _resolve_path(os.getenv("LOG_DIR"), "logs", is_vercel=is_vercel)
        ),
        "LOG_LEVEL": (os.getenv("LOG_LEVEL") or "INFO").strip().upper(),
        "HTTP_TIMEOUT_SECONDS": _parse_int(os.getenv("HTTP_TIMEOUT_SECONDS"), 10, minimum=1),
        "MAX_RESPONSE_BYTES": _parse_int(os.getenv("MAX_RESPONSE_BYTES"), 2_097_152, minimum=1024),
        "DEFAULT_RATE_LIMIT_RPS": _parse_float(os.getenv("DEFAULT_RATE_LIMIT_RPS"), 1.0, minimum=0.1),
        "PER_PAGE": _parse_int(os.getenv("PER_PAGE"), 25, minimum=1),
        "LAB_TARGETS": lab_targets,
        "ZAP_URL": (os.getenv("ZAP_URL") or "http://127.0.0.1:8080").strip(),
        "ZAP_API_KEY": (os.getenv("ZAP_API_KEY") or "").strip(),
        "AI_ENABLED": _parse_bool(os.getenv("AI_ENABLED"), default=False),
        "AI_API_KEY": (os.getenv("AI_API_KEY") or "").strip(),
        "AI_API_URL": (os.getenv("AI_API_URL") or "").strip(),
        "AI_MODEL": (os.getenv("AI_MODEL") or "").strip(),
        "HACKERONE_API_USER": (os.getenv("HACKERONE_API_USER") or "").strip(),
        "HACKERONE_API_TOKEN": (os.getenv("HACKERONE_API_TOKEN") or "").strip(),
        "BUGCROWD_API_TOKEN": (os.getenv("BUGCROWD_API_TOKEN") or "").strip(),
    }

    if overrides:
        cfg.update(overrides)
        if cfg["APP_ENV"] == "production":
            if cfg.get("LAB_TARGETS"):
                raise ValueError(
                    "LAB_TARGETS is strictly forbidden when APP_ENV=production."
                )
            override_secret = str(cfg.get("SECRET_KEY") or "")
            if not override_secret or _is_weak_secret(override_secret):
                raise ValueError(
                    "A strong SECRET_KEY (>= 32 chars, non-placeholder) is required in production."
                )

    return cfg
