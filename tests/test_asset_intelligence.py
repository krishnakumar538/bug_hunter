"""M8 domain and DNS intelligence unit tests (fully mocked)."""

from __future__ import annotations

from unittest.mock import MagicMock

from modules.asset_intelligence import analyze_asset_intelligence
from modules.target_guard import BlockedTargetError, SafeResponse
from scanner.scan_engine import ScanContext


def _make_ctx(url: str = "https://example.com/", guard=None) -> ScanContext:
    fake_guard = guard or MagicMock()
    return ScanContext(
        scan_id=1,
        target_url=url,
        mode="passive_only",
        guard=fake_guard,
        scope_checker=None,
        max_rps=1.0,
        program=None,
        scopes=[],
        config={},
    )


def test_collects_dns_records_caches_response_and_flags_missing_email_hygiene() -> None:
    guard = MagicMock()
    guard.request.return_value = SafeResponse(
        url="https://example.com/",
        status_code=200,
        headers={"Server": "nginx", "Content-Type": "text/html"},
        body=b"<html>ok</html>",
        pinned_ip="93.184.216.34",
    )

    def fake_dns(host: str, rtype: str) -> list[str]:
        if host == "_dmarc.example.com":
            return []
        return {
            "A": ["93.184.216.34"],
            "MX": ["10 mail.example.com."],
            "TXT": ["verification=abc"],
        }.get(rtype, [])

    ctx = _make_ctx(guard=guard)
    outcome = analyze_asset_intelligence(ctx, dns_query=fake_dns)

    assert outcome.status == "done"
    assert ctx.cached_response is not None
    assert outcome.data["server_info"]["pinned_ip"] == "93.184.216.34"
    titles = [f["title"] for f in outcome.data["findings"]]
    assert "Missing SPF record on mail-enabled domain" in titles
    assert "Missing DMARC record on mail-enabled domain" in titles


def test_flags_non_public_ip_in_public_dns() -> None:
    guard = MagicMock()
    guard.request.return_value = SafeResponse(
        url="https://internal.example.com/",
        status_code=200,
        headers={},
        body=b"ok",
        pinned_ip="93.184.216.34",
    )

    def fake_dns(_host: str, rtype: str) -> list[str]:
        return ["10.0.0.15"] if rtype == "A" else []

    ctx = _make_ctx(url="https://internal.example.com/", guard=guard)
    outcome = analyze_asset_intelligence(ctx, dns_query=fake_dns)
    assert any("non-public IP" in f["title"] for f in outcome.data["findings"])


def test_blocked_http_request_reports_failed_never_passed() -> None:
    guard = MagicMock()
    guard.request.side_effect = BlockedTargetError("BLOCKED_PRIVATE_IP", "Blocked IP")

    ctx = _make_ctx(guard=guard)
    outcome = analyze_asset_intelligence(ctx, dns_query=lambda _h, _r: [])
    assert outcome.status == "failed"
    assert "BLOCKED_PRIVATE_IP" in outcome.message
    assert ctx.cached_response is None


def test_literal_ip_target_skips_dns_queries() -> None:
    guard = MagicMock()
    guard.request.return_value = SafeResponse(
        url="http://127.0.0.1:8000/",
        status_code=200,
        headers={},
        body=b"lab",
        pinned_ip="127.0.0.1",
    )
    called = []

    def fail_if_called(host: str, rtype: str) -> list[str]:
        called.append((host, rtype))
        return []

    ctx = _make_ctx(url="http://127.0.0.1:8000/", guard=guard)
    outcome = analyze_asset_intelligence(ctx, dns_query=fail_if_called)
    assert outcome.status == "done"
    assert called == []
    assert outcome.data["literal_ip"] is True
