cat > modules/security_headers.py <<'EOF'
"""Passive HTTP security headers analyzer (M10)."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

from modules.target_guard import TargetGuardError, parse_and_validate_url

if TYPE_CHECKING:
    from scanner.scan_engine import ModuleOutcome, ScanContext

_MAX_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.IGNORECASE)
_MIN_HSTS_SECONDS = 15_768_000


def _finding(url: str, title: str, severity: str, description: str, evidence: str, impact: str, solution: str, vuln_type: str = "Configuration observation") -> dict[str, Any]:
    return {
        "title": title, "severity": severity, "type": vuln_type, "affected_url": url,
        "description": description, "evidence": evidence, "method": "Passive HTTP response header inspection",
        "impact": impact, "solution": solution, "confidence": "High", "module": "security_headers",
    }


def _csp_has_directive(csp: str, name: str) -> str:
    target = name.lower()
    for part in csp.split(";"):
        stripped = part.strip()
        if stripped and stripped.split()[0].lower() == target:
            return stripped
    return ""


def _inspect_headers(url: str, scheme: str, headers: dict[str, str]) -> list[dict[str, Any]]:
    lm = {k.lower(): str(v).strip() for k, v in headers.items()}
    findings: list[dict[str, Any]] = []
    if scheme == "https":
        hsts = lm.get("strict-transport-security", "")
        if not hsts:
            findings.append(_finding(url, "Missing Strict-Transport-Security (HSTS) header", "Medium", "HTTPS responses do not advertise HSTS.", "Strict-Transport-Security header absent.", "Risk of SSL-stripping downgrade.", "Add Strict-Transport-Security: max-age=31536000; includeSubDomains."))
        else:
            m = _MAX_AGE_RE.search(hsts)
            if not m or int(m.group(1)) < _MIN_HSTS_SECONDS:
                findings.append(_finding(url, "Short HSTS max-age value", "Low", "HSTS max-age < 6 months.", f"Strict-Transport-Security: {hsts[:200]}", "HTTPS pinning expires prematurely.", "Increase max-age to at least 31536000."))
    csp = lm.get("content-security-policy", "")
    if not csp:
        findings.append(_finding(url, "Missing Content-Security-Policy (CSP) header", "Medium", "No CSP header was returned.", "Content-Security-Policy header absent.", "Reduces defense-in-depth against XSS.", "Deploy a restrictive CSP using default-src 'self'."))
    else:
        sd = _csp_has_directive(csp, "script-src") or _csp_has_directive(csp, "default-src")
        if "'unsafe-inline'" in sd.lower() or "'unsafe-eval'" in sd.lower():
            findings.append(_finding(url, "Permissive CSP script directive", "Low", "CSP allows 'unsafe-inline' or 'unsafe-eval'.", sd[:240], "Weakens CSP protection against script injection.", "Replace with nonces or hashes."))
    if lm.get("x-content-type-options", "").lower() != "nosniff":
        findings.append(_finding(url, "Missing or invalid X-Content-Type-Options header", "Low", "Missing X-Content-Type-Options: nosniff.", f"X-Content-Type-Options: {lm.get('x-content-type-options', '(absent)')}", "Browsers may MIME-sniff responses.", "Set X-Content-Type-Options: nosniff."))
    if lm.get("x-frame-options", "").upper() not in {"DENY", "SAMEORIGIN"} and not (csp and _csp_has_directive(csp, "frame-ancestors")):
        findings.append(_finding(url, "Missing clickjacking protection headers", "Low", "Neither X-Frame-Options nor CSP frame-ancestors is set.", "X-Frame-Options and frame-ancestors absent.", "Pages may be framed for clickjacking.", "Set CSP frame-ancestors 'none' and/or X-Frame-Options: DENY."))
    if not lm.get("referrer-policy"):
        findings.append(_finding(url, "Missing Referrer-Policy header", "Informational", "No Referrer-Policy header was returned.", "Referrer-Policy header absent.", "Full URLs may leak in cross-origin Referer headers.", "Set Referrer-Policy: strict-origin-when-cross-origin."))
    if not lm.get("permissions-policy"):
        findings.append(_finding(url, "Missing Permissions-Policy header", "Informational", "No Permissions-Policy header was returned.", "Permissions-Policy header absent.", "Browser APIs are not explicitly restricted.", "Set a minimal Permissions-Policy."))
    acao, acac = lm.get("access-control-allow-origin", ""), lm.get("access-control-allow-credentials", "").lower()
    if acao == "*" and acac == "true":
        findings.append(_finding(url, "Wildcard CORS combined with credentials flag", "Medium", "Sets both ACAO: * and Allow-Credentials: true.", f"ACAO: {acao}; ACAC: {acac}", "Indicates risky CORS configuration.", "Allowlist explicit origins.", "Potential indicator"))
    elif acao == "*":
        findings.append(_finding(url, "Permissive wildcard CORS header", "Informational", "Access-Control-Allow-Origin is *.", "Access-Control-Allow-Origin: *", "Any origin may read unauthenticated responses.", "Restrict unless intentionally public."))
    return findings


def analyze_security_headers(ctx: ScanContext) -> ModuleOutcome:
    from scanner.scan_engine import ModuleOutcome

    response = ctx.cached_response
    if response is None:
        try:
            response = ctx.guard.request(ctx.target_url, method="GET", scope_checker=ctx.scope_checker, max_rps=ctx.max_rps)
            ctx.cached_response = response
        except TargetGuardError as exc:
            return ModuleOutcome("failed", f"Could not fetch headers ({exc.code}): {exc.message}", {"findings": []})
    findings = _inspect_headers(response.url, parse_and_validate_url(response.url).scheme, response.headers)
    return ModuleOutcome("done", f"Checked {len(response.headers)} headers; {len(findings)} observation(s).", {"header_count": len(response.headers), "findings": findings})
EOF
