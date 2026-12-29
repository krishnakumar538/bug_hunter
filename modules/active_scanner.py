cat > modules/active_scanner.py <<'EOF'
"""Permitted active checks: ZAP-scoped XSS/SQLi and listed-paths-only exposure (M13)."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin

from modules.target_guard import BlockedTargetError, TargetGuardError
from scanner.zap_integration import ZapClient, ZapUnavailableError

if TYPE_CHECKING:
    from scanner.scan_engine import ModuleOutcome, ScanContext

LISTED_METADATA_PATHS: tuple[str, ...] = ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt")
_DIR_LISTING_RE = re.compile(r"(<title>\s*index of /|<h1>\s*index of /|directory listing for /)", re.IGNORECASE)


def _is_active_permitted(ctx: ScanContext) -> tuple[bool, str]:
    if ctx.mode != "authorized_active":
        return False, "Active checks require verified authorized_active mode."
    if ctx.program is not None and not bool(ctx.program.get("automation_allowed")):
        return False, "Program policy does not permit automated active checks."
    return True, ""


def _build_zap_client(ctx: ScanContext) -> ZapClient:
    return ZapClient(str(ctx.config.get("ZAP_URL") or ""), str(ctx.config.get("ZAP_API_KEY") or ""), float(ctx.config.get("HTTP_TIMEOUT_SECONDS", 10.0)))


def _run_zap_check(ctx: ScanContext, *, module_key: str, keywords: tuple[str, ...], zap_client: ZapClient | None = None) -> ModuleOutcome:
    from scanner.scan_engine import ModuleOutcome

    allowed, reason = _is_active_permitted(ctx)
    if not allowed:
        return ModuleOutcome("skipped", reason, {"findings": []})
    client = zap_client or _build_zap_client(ctx)
    health = client.check_health()
    if health.get("status") != "connected":
        detail = health.get("detail") or health.get("status")
        return ModuleOutcome("skipped", f"OWASP ZAP unavailable ({detail}); check skipped (not passed).", {"zap_status": health.get("status"), "findings": []})
    try:
        findings = client.run_scoped_category_scan(
            context_name=f"bughunter_scan_{ctx.scan_id}_{module_key}",
            target_url=ctx.target_url,
            scopes=ctx.scopes,
            module_key=module_key,
            alert_keywords=keywords,
            scope_checker=ctx.scope_checker,
        )
    except ZapUnavailableError as exc:
        return ModuleOutcome("failed", f"ZAP scan error: {exc}", {"findings": []})
    return ModuleOutcome("done", f"ZAP scoped {module_key} complete ({len(findings)} indicator(s)).", {"findings": findings})


def run_xss_active(ctx: ScanContext, *, zap_client: ZapClient | None = None) -> ModuleOutcome:
    return _run_zap_check(ctx, module_key="xss_active", keywords=("cross site scripting", "xss"), zap_client=zap_client)


def run_sqli_active(ctx: ScanContext, *, zap_client: ZapClient | None = None) -> ModuleOutcome:
    return _run_zap_check(ctx, module_key="sqli_active", keywords=("sql injection", "sqli"), zap_client=zap_client)


def run_path_exposure(ctx: ScanContext, *, listed_paths: tuple[str, ...] = LISTED_METADATA_PATHS) -> ModuleOutcome:
    from scanner.scan_engine import ModuleOutcome

    allowed, reason = _is_active_permitted(ctx)
    if not allowed:
        return ModuleOutcome("skipped", reason, {"findings": []})
    findings, checked, skipped_excluded = [], [], []
    if ctx.cached_response is not None:
        base_text = ctx.cached_response.body[:200_000].decode("utf-8", errors="replace")
        if _DIR_LISTING_RE.search(base_text):
            findings.append({
                "title": "Web server directory listing enabled", "severity": "Medium", "type": "Configuration observation",
                "affected_url": ctx.cached_response.url, "description": "Response HTML matches a directory index page.",
                "evidence": "Matched directory listing signature.", "method": "Baseline response review",
                "impact": "Exposes unintended files.", "solution": "Disable autoindex in web server.",
                "confidence": "High", "module": "path_exposure",
            })
    for rel_path in listed_paths:
        candidate_url = urljoin(ctx.target_url, rel_path)
        if ctx.scope_checker is not None:
            try:
                ctx.scope_checker(candidate_url)
            except BlockedTargetError:
                skipped_excluded.append(rel_path)
                continue
        try:
            resp = ctx.guard.request(candidate_url, method="GET", scope_checker=ctx.scope_checker, max_rps=ctx.max_rps, follow_redirects=False)
            checked.append({"path": rel_path, "status_code": resp.status_code})
            text = resp.body[:100_000].decode("utf-8", errors="replace")
            if resp.status_code == 200 and _DIR_LISTING_RE.search(text):
                findings.append({
                    "title": f"Directory listing exposed at {rel_path}", "severity": "Medium", "type": "Configuration observation",
                    "affected_url": candidate_url, "description": f"Listed path {rel_path} returned a directory index.",
                    "evidence": f"HTTP 200 directory listing signature at {rel_path}.", "method": "Listed-path exposure check",
                    "impact": "May expose internal files.", "solution": "Disable directory auto-indexing.",
                    "confidence": "High", "module": "path_exposure",
                })
        except TargetGuardError as exc:
            checked.append({"path": rel_path, "error": exc.code})
    return ModuleOutcome("done", f"Checked {len(checked)} listed path(s), skipped {len(skipped_excluded)} excluded; {len(findings)} observation(s).", {"checked": checked, "skipped_excluded": skipped_excluded, "findings": findings})
EOF
