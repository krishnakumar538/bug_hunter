cat > scanner/zap_integration.py <<'EOF'
"""Authenticated, context-scoped OWASP ZAP REST API client (M13)."""

from __future__ import annotations

import re
import time
from typing import Any
from urllib.parse import urlsplit

import requests

from modules.target_guard import ScopeChecker, normalize_hostname, parse_and_validate_url

_RISK_TO_SEVERITY = {"High": "High", "Medium": "Medium", "Low": "Low", "Informational": "Informational"}
_CONFIDENCE_MAP = {"High": "High", "Medium": "Medium", "Low": "Low", "User Confirmed": "High", "False Positive": "Low"}


class ZapUnavailableError(RuntimeError):
    """Raised when OWASP ZAP is unconfigured, unreachable, or rejects auth."""


def build_context_regex(pattern: str, scope_type: str, target_url: str) -> str:
    parsed = parse_and_validate_url(target_url)
    kind, raw = (scope_type or "").strip().lower(), (pattern or "").strip()
    if kind == "domain":
        return rf"^https?://{re.escape(normalize_hostname(raw))}(?::\d+)?(?:/.*)?$"
    if kind == "wildcard" and raw.startswith("*."):
        return rf"^https?://(?:[a-z0-9-]+\.)+{re.escape(normalize_hostname(raw[2:]))}(?::\d+)?(?:/.*)?$"
    if kind == "path":
        clean = raw.rstrip("*")
        return rf"^https?://{re.escape(parsed.hostname)}(?::\d+)?{re.escape(clean if clean.startswith('/') else '/' + clean)}(?:/.*|\?.*|$)$"
    if kind == "url":
        parts = urlsplit(raw)
        if parts.scheme and parts.hostname:
            return rf"^{re.escape(parts.scheme.lower())}://{re.escape(normalize_hostname(parts.hostname))}(?::\d+)?{re.escape(parts.path or '/')}(?:.*)?$"
    return rf"^https?://{re.escape(parsed.hostname)}(?::\d+)?(?:/.*)?$"


def _normalize_alert(alert: dict[str, Any], module_key: str, scope_checker: ScopeChecker | None) -> dict[str, Any] | None:
    alert_url = str(alert.get("url") or "").strip()
    if alert_url and scope_checker is not None:
        try:
            scope_checker(alert_url)
        except Exception:
            return None
    return {
        "title": str(alert.get("alert") or alert.get("name") or "ZAP Alert")[:200],
        "severity": _RISK_TO_SEVERITY.get(str(alert.get("risk") or "Informational"), "Informational"),
        "type": "Potential indicator",
        "affected_url": alert_url,
        "description": str(alert.get("description") or "")[:1000],
        "evidence": str(alert.get("evidence") or "")[:300],
        "method": f"OWASP ZAP scoped scan ({module_key})",
        "impact": str(alert.get("other") or "Requires manual verification.")[:500],
        "solution": str(alert.get("solution") or "Review and remediate per OWASP guidance.")[:1000],
        "confidence": _CONFIDENCE_MAP.get(str(alert.get("confidence") or "Medium"), "Medium"),
        "module": module_key,
    }


class ZapClient:
    def __init__(self, base_url: str, api_key: str, timeout: float = 10.0) -> None:
        cleaned = (base_url or "").strip().rstrip("/")
        if cleaned:
            parts = urlsplit(cleaned)
            if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
                raise ZapUnavailableError("ZAP_URL must be a valid http/https internal URL.")
        self._base_url, self._api_key, self._timeout = cleaned, (api_key or "").strip(), float(timeout)

    def _get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        if not self._base_url:
            raise ZapUnavailableError("ZAP_URL is not configured.")
        if not self._api_key:
            raise ZapUnavailableError("ZAP_API_KEY is missing.")
        try:
            resp = requests.get(f"{self._base_url}{path}", headers={"X-ZAP-API-Key": self._api_key, "Accept": "application/json"}, params=params or {}, timeout=self._timeout)
            resp.raise_for_status()
            data = resp.json()
            return data if isinstance(data, dict) else {}
        except requests.RequestException as exc:
            raise ZapUnavailableError(f"OWASP ZAP unavailable ({type(exc).__name__}).") from exc

    def check_health(self) -> dict[str, Any]:
        if not self._api_key:
            return {"status": "missing_key", "version": ""}
        try:
            return {"status": "connected", "version": str(self._get("/JSON/core/view/version/").get("version") or "")}
        except ZapUnavailableError as exc:
            return {"status": "unavailable", "version": "", "detail": str(exc)}

    def run_scoped_category_scan(
        self, *, context_name: str, target_url: str, scopes: list[dict[str, Any]],
        module_key: str, alert_keywords: tuple[str, ...], scope_checker: ScopeChecker | None,
        max_wait_seconds: int = 120, poll_interval: float = 2.0,
    ) -> list[dict[str, Any]]:
        created = self._get("/JSON/context/action/newContext/", {"contextName": context_name})
        context_id = str(created.get("contextId") or "")
        try:
            inclusions = [s for s in scopes if not s.get("is_excluded")]
            exclusions = [s for s in scopes if s.get("is_excluded")]
            if not inclusions:
                self._get("/JSON/context/action/includeInContext/", {"contextName": context_name, "regex": build_context_regex(urlsplit(target_url).hostname or "", "domain", target_url)})
            else:
                for inc in inclusions:
                    self._get("/JSON/context/action/includeInContext/", {"contextName": context_name, "regex": build_context_regex(str(inc.get("pattern") or ""), str(inc.get("scope_type") or "domain"), target_url)})
            for exc_rule in exclusions:
                self._get("/JSON/context/action/excludeFromContext/", {"contextName": context_name, "regex": build_context_regex(str(exc_rule.get("pattern") or ""), str(exc_rule.get("scope_type") or "path"), target_url)})
            zap_scan_id = str(self._get("/JSON/ascan/action/scan/", {"url": target_url, "contextId": context_id, "recurse": "false", "inScopeOnly": "true"}).get("scan") or "")
            deadline = time.monotonic() + max_wait_seconds
            while zap_scan_id and time.monotonic() < deadline:
                try:
                    pct = int(self._get("/JSON/ascan/view/status/", {"scanId": zap_scan_id}).get("status", "100"))
                except ValueError:
                    pct = 100
                if pct >= 100:
                    break
                time.sleep(poll_interval)
            findings: list[dict[str, Any]] = []
            for alert in self._get("/JSON/core/view/alerts/", {"baseurl": target_url, "start": 0, "count": 200}).get("alerts") or []:
                title_lower = str(alert.get("alert") or alert.get("name") or "").lower()
                if any(kw in title_lower for kw in alert_keywords):
                    norm = _normalize_alert(alert, module_key, scope_checker)
                    if norm is not None:
                        findings.append(norm)
            return findings
        finally:
            try:
                self._get("/JSON/context/action/removeContext/", {"contextName": context_name})
            except ZapUnavailableError:
                pass
EOF
