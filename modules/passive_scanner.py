cat > modules/passive_scanner.py <<'EOF'
"""Passive HTML/header/response analyzers covering 4 timeline checks (M12)."""

from __future__ import annotations

import re
from html.parser import HTMLParser
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urljoin, urlsplit

from modules.target_guard import SafeResponse, TargetGuardError

if TYPE_CHECKING:
    from scanner.scan_engine import ModuleOutcome, ScanContext

_DISCLOSURE_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-generator")
_VERSION_RE = re.compile(r"\d+\.\d+")
_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_SENSITIVE_COMMENT_RE = re.compile(r"\b(todo|fixme|hack|debug|password|passwd|secret|api[_-]?key|token|staging|internal)\b", re.IGNORECASE)
_STACK_TRACE_RE = re.compile(r"(traceback \(most recent call last\)|syntax error in sql|exception in thread|fatal error:.*on line \d+|stack trace:)", re.IGNORECASE)
_SECRET_PATTERNS = (
    ("AWS access key ID indicator", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Private key block indicator", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
)
_CSRF_FIELD_RE = re.compile(r"(csrf|xsrf|authenticity_token|__requestverificationtoken|_token|nonce)", re.IGNORECASE)
_SESSION_QUERY_RE = re.compile(r"^(jsessionid|phpsessid|sid|session|sessionid|auth|token|access_token|jwt)$", re.IGNORECASE)
_DOM_SINK_RE = re.compile(r"(\.innerHTML\s*=|\.outerHTML\s*=|document\.write\s*\(|insertAdjacentHTML\s*\(|\beval\s*\()", re.IGNORECASE)


class _FormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict[str, Any]] = []
        self._current: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        am = {k.lower(): (v or "") for k, v in attrs}
        if tag.lower() == "form":
            self._current = {"method": (am.get("method") or "get").lower(), "action": am.get("action") or "", "inputs": []}
            self.forms.append(self._current)
        elif tag.lower() == "input" and self._current is not None:
            self._current["inputs"].append({"type": (am.get("type") or "text").lower(), "name": am.get("name") or ""})

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form":
            self._current = None


def _get_baseline(ctx: ScanContext) -> tuple[SafeResponse | None, str]:
    if ctx.cached_response is not None:
        return ctx.cached_response, ""
    try:
        resp = ctx.guard.request(ctx.target_url, method="GET", scope_checker=ctx.scope_checker, max_rps=ctx.max_rps)
        ctx.cached_response = resp
        return resp, ""
    except TargetGuardError as exc:
        return None, f"{exc.code}: {exc.message}"


def _decode_body(response: SafeResponse) -> str:
    ct = response.get_header("Content-Type").lower()
    if any(t in ct for t in ("image/", "font/", "audio/", "video/", "octet-stream")):
        return ""
    return response.body[:500_000].decode("utf-8", errors="replace")


def _mask(raw: str) -> str:
    return "[REDACTED]" if len(raw) <= 8 else f"{raw[:4]}…[REDACTED]"


def _f(url: str, module: str, title: str, severity: str, vtype: str, desc: str, ev: str, method: str, impact: str, sol: str, conf: str = "Medium") -> dict[str, Any]:
    return {"title": title, "severity": severity, "type": vtype, "affected_url": url, "description": desc, "evidence": ev[:350], "method": method, "impact": impact, "solution": sol, "confidence": conf, "module": module}


def analyze_info_disclosure(ctx: ScanContext) -> ModuleOutcome:
    from scanner.scan_engine import ModuleOutcome

    response, err = _get_baseline(ctx)
    if response is None:
        return ModuleOutcome("failed", f"Could not inspect response ({err}).", {"findings": []})
    findings: list[dict[str, Any]] = []
    lh = {k.lower(): str(v).strip() for k, v in response.headers.items()}
    for hdr in _DISCLOSURE_HEADERS:
        val = lh.get(hdr, "")
        if val and _VERSION_RE.search(val):
            findings.append(_f(response.url, "info_disclosure", f"Software version disclosed via {hdr} header", "Informational", "Configuration observation", f"Header {hdr} exposes version info.", f"{hdr}: {val}", "Passive response header review", "Helps attackers prioritize CVE lookups.", f"Suppress version strings in {hdr}.", "High"))
    body = _decode_body(response)
    if body:
        m = _STACK_TRACE_RE.search(body)
        if m:
            findings.append(_f(response.url, "info_disclosure", "Stack trace or debug error signature detected", "Medium", "Potential indicator", "Body contains text resembling a stack trace or DB error.", f"Matched: {m.group(0)[:180]}", "Passive body signature check", "May expose file paths or query details.", "Disable debug output in production.", "Medium"))
        for comment in _COMMENT_RE.findall(body)[:50]:
            cleaned = " ".join(comment.split())
            if _SENSITIVE_COMMENT_RE.search(cleaned):
                findings.append(_f(response.url, "info_disclosure", "Potentially sensitive keyword in HTML comment", "Informational", "Potential indicator", "HTML comment references internal/debug keywords.", f"<!-- {cleaned[:140]} -->", "Passive HTML comment inspection", "May leak internal notes.", "Strip dev comments before deploy.", "Low"))
                break
        for label, pat in _SECRET_PATTERNS:
            sm = pat.search(body)
            if sm:
                findings.append(_f(response.url, "info_disclosure", label, "High", "Potential indicator", f"Body matches {label.lower()}. Value masked.", f"Matched: {_mask(sm.group(0))}", "Passive secret-pattern scan", "Exposed credentials risk unauthorized access.", "Rotate credential and remove from responses.", "Medium"))
    return ModuleOutcome("done", f"Information disclosure check complete ({len(findings)} observation(s)).", {"findings": findings})


def analyze_csrf_indicators(ctx: ScanContext) -> ModuleOutcome:
    from scanner.scan_engine import ModuleOutcome

    response, err = _get_baseline(ctx)
    if response is None:
        return ModuleOutcome("failed", f"Could not inspect forms ({err}).", {"findings": []})
    parser = _FormParser()
    parser.feed(_decode_body(response))
    findings, post_forms = [], 0
    for form in parser.forms:
        if form["method"] != "post":
            continue
        post_forms += 1
        if not any(i["type"] == "hidden" and _CSRF_FIELD_RE.search(i["name"]) for i in form["inputs"]):
            findings.append(_f(response.url, "csrf_indicators", "POST form without visible CSRF token field", "Medium", "Potential indicator", "HTML POST form lacks a common hidden CSRF input. Check custom headers/SameSite.", f"<form method='post' action='{(form['action'] or '(same URL)')[:120]}'>", "Passive HTML form parsing", "May permit forged cross-site actions.", "Use anti-CSRF tokens or custom headers + SameSite cookies.", "Low"))
    return ModuleOutcome("done", f"Inspected {post_forms} POST form(s); {len(findings)} CSRF indicator(s).", {"post_forms": post_forms, "findings": findings})


def analyze_auth_session(ctx: ScanContext) -> ModuleOutcome:
    from scanner.scan_engine import ModuleOutcome

    response, err = _get_baseline(ctx)
    if response is None:
        return ModuleOutcome("failed", f"Could not review auth/session ({err}).", {"findings": []})
    findings: list[dict[str, Any]] = []
    parts = urlsplit(response.url)
    for param_name in parse_qs(parts.query, keep_blank_values=False):
        if _SESSION_QUERY_RE.match(param_name):
            findings.append(_f(response.url, "auth_session", f"Session-like token parameter in URL ('{param_name}')", "Medium", "Potential indicator", f"Query string contains '{param_name}'.", f"Parameter: {param_name}=[REDACTED]", "Passive URL parameter inspection", "URL tokens leak via logs and Referer headers.", "Use HttpOnly Secure cookies or headers.", "Medium"))
    parser = _FormParser()
    parser.feed(_decode_body(response))
    pw_forms = 0
    for form in parser.forms:
        if not any(i["type"] == "password" for i in form["inputs"]):
            continue
        pw_forms += 1
        action_url = urljoin(response.url, form["action"]) if form["action"] else response.url
        if parts.scheme.lower() != "https" or urlsplit(action_url).scheme.lower() != "https":
            findings.append(_f(response.url, "auth_session", "Password form served or submitted over unencrypted HTTP", "High", "Configuration observation", "Password form uses plain HTTP.", f"page_scheme={parts.scheme}; action={action_url[:150]}", "Passive login-form transport inspection", "Credentials may be intercepted.", "Serve and submit login forms over HTTPS only.", "High"))
        if form["method"] == "get":
            findings.append(_f(response.url, "auth_session", "Password form uses HTTP GET method", "High", "Potential indicator", "Password form submits via GET.", f"<form method='get' action='{action_url[:120]}'>", "Passive login-form method inspection", "Credentials appear in URL logs.", "Use method='post' over HTTPS.", "High"))
    return ModuleOutcome("done", f"Reviewed {pw_forms} password form(s) and URL params ({len(findings)} finding(s)).", {"password_forms": pw_forms, "findings": findings})


def analyze_xss_passive(ctx: ScanContext) -> ModuleOutcome:
    from scanner.scan_engine import ModuleOutcome

    response, err = _get_baseline(ctx)
    if response is None:
        return ModuleOutcome("failed", f"Could not inspect XSS indicators ({err}).", {"findings": []})
    body = _decode_body(response)
    findings: list[dict[str, Any]] = []
    if body:
        sm = _DOM_SINK_RE.search(body)
        if sm:
            findings.append(_f(response.url, "xss_passive", "Potential client-side DOM sink observed", "Informational", "Potential indicator", "Response contains JS DOM sink patterns.", f"Pattern: {sm.group(0)[:100]}", "Passive DOM sink pattern check", "Unencoded input may cause DOM XSS.", "Use textContent/createElement or sanitize HTML.", "Low"))
        for name, values in parse_qs(urlsplit(response.url).query, keep_blank_values=False).items():
            for val in values:
                if len(val) >= 5 and val in body:
                    findings.append(_f(response.url, "xss_passive", f"Query parameter '{name}' value reflected in response body", "Low", "Potential indicator", f"Baseline response reflects '{name}'. Verify encoding context manually.", f"Reflected parameter: {name}", "Passive reflection indicator check", "Unencoded reflection may enable XSS.", "Apply context-aware encoding and CSP.", "Low"))
                    break
    return ModuleOutcome("done", f"Passive XSS indicator scan complete ({len(findings)} indicator(s)).", {"findings": findings})
EOF
