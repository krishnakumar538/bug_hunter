"""M11 cookie security analyzer unit tests."""

from __future__ import annotations

from unittest.mock import MagicMock

from modules.cookie_analyzer import analyze_cookies
from modules.target_guard import SafeResponse
from scanner.scan_engine import ScanContext


def _ctx(url: str, set_cookies: tuple[str, ...]) -> ScanContext:
    resp = SafeResponse(
        url=url,
        status_code=200,
        headers={},
        body=b"ok",
        pinned_ip="93.184.216.34",
        set_cookies=set_cookies,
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


def test_hardened_cookie_produces_no_findings() -> None:
    ctx = _ctx(
        "https://app.example.com/",
        ("__Host-session=secret123; Path=/; Secure; HttpOnly; SameSite=Lax",),
    )
    outcome = analyze_cookies(ctx)
    assert outcome.status == "done"
    assert outcome.data["cookies_checked"] == 1
    assert outcome.data["findings"] == []


def test_weak_cookies_flagged_and_values_redacted() -> None:
    ctx = _ctx(
        "https://app.example.com/",
        (
            "sessionid=SUPER_SECRET_TOKEN_ABC; Path=/; Domain=example.com",
            "__Host-id=OTHER_SECRET; Path=/sub; SameSite=None",
        ),
    )
    outcome = analyze_cookies(ctx)
    assert outcome.data["cookies_checked"] == 2
    findings = outcome.data["findings"]
    assert findings
    evidence_blob = " ".join(f["evidence"] for f in findings)
    assert "SUPER_SECRET_TOKEN_ABC" not in evidence_blob
    assert "OTHER_SECRET" not in evidence_blob
    assert "<REDACTED>" in evidence_blob
    titles = [f["title"] for f in findings]
    assert any("missing Secure" in t for t in titles)
    assert any("missing HttpOnly" in t for t in titles)
    assert any("parent domain" in t for t in titles)
    assert any("__Host-" in t for t in titles)
