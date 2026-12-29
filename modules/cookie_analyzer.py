cat > modules/cookie_analyzer.py <<'EOF'
"""Passive HTTP Set-Cookie security analyzer (M11)."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

from modules.target_guard import TargetGuardError, parse_and_validate_url

if TYPE_CHECKING:
    from scanner.scan_engine import ModuleOutcome, ScanContext

_SESSION_NAME_RE = re.compile(r"(sess|sid|auth|token|jwt|phpsessid|jsessionid|aspsessionid|csrftoken|remember)", re.IGNORECASE)


def parse_set_cookie(header_value: str) -> dict[str, Any]:
    parts = [s.strip() for s in header_value.split(";") if s.strip()]
    if not parts or "=" not in parts[0]:
        return {"name": "", "attrs": {}, "redacted": ""}
    name, _ = parts[0].split("=", 1)
    name = name.strip()
    attrs: dict[str, str | bool] = {}
    safe_parts: list[str] = []
    for attr in parts[1:]:
        if "=" in attr:
            k, v = attr.split("=", 1)
            attrs[k.strip().lower()] = v.strip()
            safe_parts.append(f"{k.strip()}={v.strip()}")
        else:
            attrs[attr.lower()] = True
            safe_parts.append(attr)
    redacted = f"{name}=<REDACTED>" + (f"; {'; '.join(safe_parts)}" if safe_parts else "")
    return {"name": name, "attrs": attrs, "redacted": redacted}


def _cf(url: str, title: str, severity: str, description: str, evidence: str, impact: str, solution: str) -> dict[str, Any]:
    return {
        "title": title, "severity": severity, "type": "Configuration observation", "affected_url": url,
        "description": description, "evidence": evidence, "method": "Passive Set-Cookie attribute review",
        "impact": impact, "solution": solution, "confidence": "High", "module": "cookie_security",
    }


def _audit_cookie(url: str, hostname: str, raw_header: str) -> list[dict[str, Any]]:
    parsed = parse_set_cookie(raw_header)
    name = parsed["name"]
    if not name:
        return []
    attrs, evidence = parsed["attrs"], parsed["redacted"][:300]
    is_session = bool(_SESSION_NAME_RE.search(name))
    has_secure, has_httponly = bool(attrs.get("secure")), bool(attrs.get("httponly"))
    samesite = str(attrs.get("samesite") or "").strip().lower()
    domain = str(attrs.get("domain") or "").strip().lstrip(".").lower()
    path = str(attrs.get("path") or "").strip()
    findings: list[dict[str, Any]] = []
    if not has_secure:
        findings.append(_cf(url, f"Cookie '{name}' missing Secure flag", "Medium" if is_session else "Low", f"Cookie '{name}' may be sent over HTTP.", evidence, "Observers may intercept cookie over plaintext HTTP.", f"Add Secure flag to '{name}'."))
    if not has_httponly:
        findings.append(_cf(url, f"Cookie '{name}' missing HttpOnly flag", "Medium" if is_session else "Low", f"Cookie '{name}' is readable by JavaScript.", evidence, "XSS could steal this cookie.", f"Add HttpOnly flag to '{name}'."))
    if samesite == "none" and not has_secure:
        findings.append(_cf(url, f"Cookie '{name}' uses SameSite=None without Secure", "Medium", "SameSite=None requires Secure.", evidence, "Risk of rejection or cross-site leakage.", "Pair SameSite=None with Secure or use Lax/Strict."))
    elif not samesite:
        findings.append(_cf(url, f"Cookie '{name}' missing SameSite attribute", "Low", "No explicit SameSite policy.", evidence, "Weaker CSRF defense-in-depth.", "Set SameSite=Lax or Strict."))
    if domain and domain != hostname and hostname.endswith(f".{domain}"):
        findings.append(_cf(url, f"Cookie '{name}' scoped broadly to parent domain", "Low", f"Domain={domain} exposes cookie to sibling subdomains.", evidence, "Sibling subdomain compromise affects cookie.", "Omit Domain attribute."))
    if name.startswith("__Host-") and (not has_secure or path != "/" or domain):
        findings.append(_cf(url, f"Cookie '{name}' violates __Host- prefix requirements", "Medium", "__Host- requires Secure, Path=/, and no Domain.", evidence, "Invalidly scoped __Host- cookie.", "Set Secure, Path=/, omit Domain."))
    elif name.startswith("__Secure-") and not has_secure:
        findings.append(_cf(url, f"Cookie '{name}' violates __Secure- prefix requirement", "Medium", "__Secure- requires Secure.", evidence, "Browsers may reject cookie.", "Add Secure flag."))
    return findings


def analyze_cookies(ctx: ScanContext) -> ModuleOutcome:
    from scanner.scan_engine import ModuleOutcome

    response = ctx.cached_response
    if response is None:
        try:
            response = ctx.guard.request(ctx.target_url, method="GET", scope_checker=ctx.scope_checker, max_rps=ctx.max_rps)
            ctx.cached_response = response
        except TargetGuardError as exc:
            return ModuleOutcome("failed", f"Could not inspect cookies ({exc.code}): {exc.message}", {"cookies_checked": 0, "findings": []})
    raw_cookies = list(response.set_cookies)
    if not raw_cookies and response.get_header("Set-Cookie"):
        raw_cookies = [response.get_header("Set-Cookie")]
    hostname = parse_and_validate_url(response.url).hostname
    findings, names = [], []
    for hv in raw_cookies:
        names.append(parse_set_cookie(hv)["name"])
        findings.extend(_audit_cookie(response.url, hostname, hv))
    return ModuleOutcome("done", f"Inspected {len(raw_cookies)} Set-Cookie header(s); {len(findings)} observation(s).", {"cookies_checked": len(raw_cookies), "cookie_names": [n for n in names if n], "findings": findings})
EOF
