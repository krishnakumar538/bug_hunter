"""M1 smoke and security guardrail tests."""

from __future__ import annotations

import logging

import pytest

from app import SecretRedactionFilter, create_app
from config import build_config, get_integration_status


def test_health_endpoint_ok() -> None:
    test_app = create_app(env_name="testing")
    client = test_app.test_client()

    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["status"] == "ok"
    assert data["app"] == "BugHunter"
    assert data["env"] == "testing"
    assert "timestamp" in data


def test_index_renders_and_sets_security_headers() -> None:
    test_app = create_app(env_name="testing")
    client = test_app.test_client()

    resp = client.get("/")
    assert resp.status_code == 200
    assert b"BugHunter" in resp.data
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert "default-src 'self'" in resp.headers["Content-Security-Policy"]


def test_api_404_uses_unified_json_error_envelope() -> None:
    test_app = create_app(env_name="testing")
    client = test_app.test_client()

    resp = client.get("/api/nonexistent")
    assert resp.status_code == 404
    body = resp.get_json()
    assert "error" in body
    assert set(body["error"].keys()) == {"code", "message"}
    assert body["error"]["code"] == "PAGE_NOT_FOUND"


def test_html_404_renders_clean_error_page() -> None:
    test_app = create_app(env_name="testing")
    client = test_app.test_client()

    resp = client.get("/does-not-exist")
    assert resp.status_code == 404
    assert b"HTTP 404" in resp.data
    assert b"Traceback" not in resp.data


def test_production_refuses_lab_targets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECRET_KEY", "a" * 40)
    monkeypatch.setenv("LAB_TARGETS", "http://127.0.0.1:8000")

    with pytest.raises(ValueError, match="LAB_TARGETS"):
        build_config(env_name="production")


def test_production_refuses_weak_or_placeholder_secret(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LAB_TARGETS", "")
    monkeypatch.setenv("SECRET_KEY", "replace-with-64-hex-characters")

    with pytest.raises(ValueError, match="SECRET_KEY"):
        build_config(env_name="production")


def test_production_accepts_strong_secret_and_sets_secure_cookies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LAB_TARGETS", "")
    monkeypatch.setenv("SECRET_KEY", "x" * 48)

    test_app = create_app(env_name="production")
    assert test_app.config["SESSION_COOKIE_SECURE"] is True
    assert test_app.config["DEBUG"] is False
    client = test_app.test_client()
    resp = client.get("/health")
    assert "Strict-Transport-Security" in resp.headers


def test_integration_status_never_exposes_secret_values(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ZAP_API_KEY", "super-secret-zap-key-123456")
    monkeypatch.setenv("AI_API_KEY", "")

    cfg = build_config(env_name="testing")
    status = get_integration_status(cfg)
    assert status["ZAP_API_KEY"] == "Configured"
    assert status["AI_API_KEY"] == "Missing"
    assert "super-secret-zap-key-123456" not in str(status)


def test_secret_redaction_filter_masks_secrets_and_bearer() -> None:
    flt = SecretRedactionFilter(["my-top-secret-token-999"])
    record = logging.LogRecord(
        name="test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Header=%s key=%s",
        args=("Bearer eyJhbGciOiJIUzI1NiJ9.abc", "my-top-secret-token-999"),
        exc_info=None,
    )
    assert flt.filter(record) is True
    rendered = record.getMessage()
    assert "my-top-secret-token-999" not in rendered
    assert "eyJhbGciOiJIUzI1NiJ9" not in rendered
    assert "[REDACTED]" in rendered

