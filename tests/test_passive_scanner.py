"""M12 passive analysis tests (zero external requests, zero payloads)."""

from __future__ import annotations

from unittest.mock import MagicMock

from modules.passive_scanner import (
    analyze_auth_session,
    analyze_csrf_indicators,
    analyze_info_disclosure,
    analyze_xss_passive,
)
from modules.target_guard import SafeResponse
from scanner.scan_engine import ScanContext


def _ctx(url: str, headers: dict[str, str], body: str) -> ScanContext:
    resp = SafeResponse(
        url=url,
        status_code=200,
        headers=headers,
        body=body.encode("utf-8"),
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


def test_info_disclosure_masks_secret_and_flags_banners() -> None:
    fake_aws = "AKIA" + "0123456789ABCDEF"
    ctx = _ctx(
        "https://example.com/",
        {"Server": "nginx/1.24.0", "X-Powered-By": "PHP/8.1"},
        f"<!-- TODO remove staging key --><div>{fake_aws}</div>",
    )
    outcome = analyze_info_disclosure(ctx)
    assert outcome.status == "done"
    blob = " ".join(f["evidence"] for f in outcome.data["findings"])
    assert fake_aws not in blob
    assert "[REDACTED]" in blob
    assert len(outcome.data["findings"]) >= 3


def test_csrf_indicators_distinguishes_protected_vs_unprotected_post_forms() -> None:
    html = """
    <form method="post" action="/update"><input name="email"></form>
    <form method="post" action="/safe"><input type="hidden" name="csrf_token" value="x"></form>
    """
    outcome = analyze_csrf_indicators(_ctx("https://example.com/", {}, html))
    assert outcome.data["post_forms"] == 2
    assert len(outcome.data["findings"]) == 1
    assert outcome.data["findings"][0]["type"] == "Potential indicator"


def test_auth_session_flags_http_password_get_method_and_url_token() -> None:
    html = '<form method="get" action="/login"><input type="password" name="pw"></form>'
    ctx = _ctx("http://example.com/login?token=abc12345", {}, html)
    outcome = analyze_auth_session(ctx)
    titles = [f["title"] for f in outcome.data["findings"]]
    assert any("token parameter" in t for t in titles)
    assert any("unencrypted HTTP" in t for t in titles)
    assert any("GET method" in t for t in titles)


def test_xss_passive_flags_dom_sink_and_reflection_as_indicators() -> None:
    html = "<script>el.innerHTML = data;</script><p>Hello SampleQuery</p>"
    ctx = _ctx("https://example.com/?q=SampleQuery", {}, html)
    outcome = analyze_xss_passive(ctx)
    assert len(outcome.data["findings"]) == 2
    assert all(f["type"] == "Potential indicator" for f in outcome.data["findings"])

