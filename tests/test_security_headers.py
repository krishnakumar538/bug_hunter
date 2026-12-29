"""M10 security headers analyzer unit tests."""

from __future__ import annotations

from unittest.mock import MagicMock

from modules.security_headers import analyze_security_headers
from modules.target_guard import SafeResponse
from scanner.scan_engine import ScanContext


def _ctx(url: str, headers: dict[str, str]) -> ScanContext:
    resp = SafeResponse(
        url=url,
        status_code=200,
        headers=headers,
        body=b"<html></html>",
        pinned_ip="93.184.216.34",
    )
    return ScanContext(
        scan_id=1,
        target_url=url,
        mode="passive_only",
        guard=MagicMock(),
        scope_checker=None,
        max_rps=1.0,
        program=None,
        scopes=[],
        config={},
        cached_response=resp,
    )


def test_strong_headers_produce_no_findings_and_avoid_extra_http_call() -> None:
    ctx = _ctx(
        "https://example.com/",
        {
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=(), microphone=()",
        },
    )
    outcome = analyze_security_headers(ctx)
    assert outcome.status == "done"
    assert outcome.data["findings"] == []
    ctx.guard.request.assert_not_called()


def test_flags_missing_headers_unsafe_csp_and_risky_cors() -> None:
    ctx = _ctx(
        "https://example.com/",
        {
            "Content-Security-Policy": "script-src 'self' 'unsafe-inline'",
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Credentials": "true",
        },
    )
    outcome = analyze_security_headers(ctx)
    titles = [f["title"] for f in outcome.data["findings"]]
    assert any("HSTS" in t for t in titles)
    assert any("Permissive CSP" in t for t in titles)
    assert any("X-Content-Type-Options" in t for t in titles)
    assert any("clickjacking" in t for t in titles)
    assert any("CORS" in t for t in titles)
