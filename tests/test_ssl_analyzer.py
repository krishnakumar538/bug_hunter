"""M9 SSL/TLS analyzer unit tests (fully mocked)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

from modules.ssl_analyzer import analyze_ssl_tls
from modules.target_guard import BlockedTargetError
from scanner.scan_engine import ScanContext


def _ctx(url: str, pinned_ip: str = "93.184.216.34") -> ScanContext:
    guard = MagicMock()
    guard.resolve_and_validate.return_value = pinned_ip
    return ScanContext(
        scan_id=1,
        target_url=url,
        mode="passive_only",
        guard=guard,
        scope_checker=None,
        max_rps=1.0,
        program=None,
        scopes=[],
        config={"HTTP_TIMEOUT_SECONDS": 5},
    )


def _cert_date(days_from_now: int) -> str:
    dt = datetime.now(timezone.utc) + timedelta(days=days_from_now)
    return dt.strftime("%b %d %H:%M:%S %Y GMT")


def test_http_target_flags_missing_tls() -> None:
    outcome = analyze_ssl_tls(_ctx("http://example.com/"))
    assert outcome.status == "done"
    assert outcome.data["tls_enabled"] is False
    assert outcome.data["findings"][0]["severity"] == "Medium"


def test_modern_tls_and_valid_cert_produce_no_findings() -> None:
    def fake_tls(_ip, _host, _port, _timeout):
        return {
            "verified": True,
            "verification_error": "",
            "protocol": "TLSv1.3",
            "cipher_name": "TLS_AES_256_GCM_SHA384",
            "cipher_bits": 256,
            "subject": "commonName=example.com",
            "issuer": "commonName=Example CA",
            "not_before": _cert_date(-30),
            "not_after": _cert_date(90),
            "san_count": 2,
        }

    outcome = analyze_ssl_tls(_ctx("https://example.com/"), tls_inspector=fake_tls)
    assert outcome.status == "done"
    assert outcome.data["findings"] == []


def test_legacy_protocol_weak_cipher_and_expiring_cert_flagged() -> None:
    def fake_tls(_ip, _host, _port, _timeout):
        return {
            "verified": True,
            "verification_error": "",
            "protocol": "TLSv1.1",
            "cipher_name": "RC4-SHA",
            "cipher_bits": 128,
            "subject": "commonName=example.com",
            "issuer": "commonName=Example CA",
            "not_before": _cert_date(-300),
            "not_after": _cert_date(10),
            "san_count": 1,
        }

    outcome = analyze_ssl_tls(_ctx("https://example.com/"), tls_inspector=fake_tls)
    titles = [f["title"] for f in outcome.data["findings"]]
    assert any("Deprecated TLS" in t for t in titles)
    assert any("Weak TLS cipher" in t for t in titles)
    assert any("expires within 14 days" in t for t in titles)


def test_unverified_cert_reports_high_observation() -> None:
    def fake_tls(_ip, _host, _port, _timeout):
        return {
            "verified": False,
            "verification_error": "self-signed certificate",
            "protocol": "",
            "cipher_name": "",
            "cipher_bits": 0,
        }

    outcome = analyze_ssl_tls(_ctx("https://example.com/"), tls_inspector=fake_tls)
    assert outcome.status == "done"
    assert outcome.data["findings"][0]["severity"] == "High"


def test_blocked_ip_fails_cleanly_without_handshake() -> None:
    ctx = _ctx("https://example.com/")
    ctx.guard.resolve_and_validate.side_effect = BlockedTargetError("BLOCKED_PRIVATE_IP", "blocked")
    called = []
    outcome = analyze_ssl_tls(ctx, tls_inspector=lambda *a: called.append(a) or {})
    assert outcome.status == "failed"
    assert called == []
