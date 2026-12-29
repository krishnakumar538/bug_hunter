"""M13 active scanner and OWASP ZAP integration tests (fully mocked)."""

from __future__ import annotations

from unittest.mock import MagicMock

from modules.active_scanner import run_path_exposure, run_sqli_active, run_xss_active
from modules.scope_validator import make_scope_checker
from modules.target_guard import SafeResponse
from scanner.scan_engine import ScanContext
from scanner.zap_integration import build_context_regex


def _ctx(mode: str = "authorized_active", automation_allowed: bool = True) -> ScanContext:
    program = {"id": 1, "automation_allowed": 1 if automation_allowed else 0}
    scopes = [
        {"pattern": "example.com", "scope_type": "domain", "is_excluded": 0},
        {"pattern": "/robots.txt", "scope_type": "path", "is_excluded": 1},
    ]
    return ScanContext(
        scan_id=7,
        target_url="https://example.com/",
        mode=mode,
        guard=MagicMock(),
        scope_checker=make_scope_checker(program, scopes),
        max_rps=1.0,
        program=program,
        scopes=scopes,
        config={"ZAP_URL": "http://127.0.0.1:8080", "ZAP_API_KEY": ""},
    )


def test_active_checks_refuse_passive_mode_or_disallowed_automation() -> None:
    zap = MagicMock()
    assert run_xss_active(_ctx("passive_only", True), zap_client=zap).status == "skipped"
    assert run_sqli_active(_ctx("authorized_active", False), zap_client=zap).status == "skipped"
    assert run_path_exposure(_ctx("passive_only", True)).status == "skipped"
    zap.run_scoped_category_scan.assert_not_called()


def test_zap_unavailable_skips_honestly_never_passes() -> None:
    zap = MagicMock()
    zap.check_health.return_value = {"status": "unavailable", "detail": "Connection refused"}
    outcome = run_xss_active(_ctx(), zap_client=zap)
    assert outcome.status == "skipped"
    assert "unavailable" in outcome.message.lower()


def test_path_exposure_skips_excluded_listed_path_and_flags_listing() -> None:
    ctx = _ctx()
    ctx.guard.request.return_value = SafeResponse(
        url="https://example.com/sitemap.xml",
        status_code=200,
        headers={"Content-Type": "text/html"},
        body=b"<html><title>Index of /</title></html>",
        pinned_ip="93.184.216.34",
    )
    outcome = run_path_exposure(ctx)
    assert outcome.status == "done"
    assert "/robots.txt" in outcome.data["skipped_excluded"]
    assert all("/robots.txt" not in str(c) for c in ctx.guard.request.call_args_list)
    assert any("Directory listing" in f["title"] for f in outcome.data["findings"])


def test_zap_context_regex_escapes_host_boundaries() -> None:
    dom_re = build_context_regex("example.com", "domain", "https://example.com/")
    assert dom_re.startswith("^https?://example\\.com")
    wc_re = build_context_regex("*.example.com", "wildcard", "https://api.example.com/")
    assert "(?:[a-z0-9-]+\\.)+example\\.com" in wc_re
