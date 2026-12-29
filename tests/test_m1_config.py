cat > tests/test_m1_config.py <<'EOF'
import pytest
from app import SecretRedactionFilter, create_app
from config import build_config, get_integration_status


def test_health_and_security_headers(tmp_path):
    app = create_app("testing", {"DATABASE_PATH": str(tmp_path / "t.db"), "REPORTS_DIR": str(tmp_path / "r"), "LOG_DIR": str(tmp_path / "l")})
    res = app.test_client().get("/health")
    assert res.status_code == 200
    assert res.get_json()["database"] == "ok"
    assert "script-src 'self'" in res.headers.get("Content-Security-Policy", "")
    assert "media-src 'self'" in res.headers.get("Content-Security-Policy", "")
    assert res.headers.get("X-Frame-Options") == "DENY"


def test_api_404_envelope(tmp_path):
    app = create_app("testing", {"DATABASE_PATH": str(tmp_path / "t.db"), "REPORTS_DIR": str(tmp_path / "r"), "LOG_DIR": str(tmp_path / "l")})
    res = app.test_client().get("/api/does-not-exist")
    assert res.status_code == 404
    body = res.get_json()
    assert "error" in body and "code" in body["error"] and "message" in body["error"]


def test_production_refuses_lab_targets():
    with pytest.raises(ValueError, match="LAB_TARGETS"):
        build_config("production", {"SECRET_KEY": "a" * 40, "LAB_TARGETS": ("http://127.0.0.1:5001",)})


def test_production_refuses_weak_secret():
    with pytest.raises(ValueError, match="SECRET_KEY"):
        build_config("production", {"SECRET_KEY": "short", "LAB_TARGETS": ()})


def test_secret_status_and_redaction():
    cfg = build_config("testing", {"AI_API_KEY": "super-secret-value-123"})
    status = get_integration_status(cfg)
    assert status["AI_API_KEY"] == "Configured"
    flt = SecretRedactionFilter(["super-secret-value-123"])
    assert "super-secret-value-123" not in flt.redact("token=super-secret-value-123 Bearer abc.def.ghi")
EOF
