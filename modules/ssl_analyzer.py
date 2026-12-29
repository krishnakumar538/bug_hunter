cat > modules/ssl_analyzer.py <<'EOF'
"""Passive, IP-pinned SSL/TLS certificate and protocol analyzer (M9)."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Callable

from modules.target_guard import BlockedTargetError, parse_and_validate_url

if TYPE_CHECKING:
    from scanner.scan_engine import ModuleOutcome, ScanContext

TlsInspectorFn = Callable[[str, str, int, float], dict[str, Any]]
_LEGACY_PROTOCOLS = frozenset({"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"})
_WEAK_CIPHER_TOKENS = ("RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "ANON")


def _format_name(dn_tuple: Any) -> str:
    return ", ".join(f"{k}={v}" for rdn in (dn_tuple or ()) for k, v in rdn)


def default_tls_inspector(pinned_ip: str, sni_hostname: str, port: int, timeout: float = 8.0) -> dict[str, Any]:
    context = ssl.create_default_context()
    family = socket.AF_INET6 if ":" in pinned_ip else socket.AF_INET
    raw_sock = socket.socket(family, socket.SOCK_STREAM)
    raw_sock.settimeout(timeout)
    try:
        raw_sock.connect((pinned_ip, port))
        try:
            with context.wrap_socket(raw_sock, server_hostname=sni_hostname) as tls_sock:
                cert = tls_sock.getpeercert() or {}
                cipher = tls_sock.cipher() or ("", "", 0)
                return {
                    "verified": True, "verification_error": "", "protocol": tls_sock.version() or "",
                    "cipher_name": str(cipher[0]), "cipher_bits": int(cipher[2] or 0),
                    "subject": _format_name(cert.get("subject")), "issuer": _format_name(cert.get("issuer")),
                    "not_before": str(cert.get("notBefore") or ""), "not_after": str(cert.get("notAfter") or ""),
                    "san_count": len(cert.get("subjectAltName") or ()),
                }
        except ssl.SSLCertVerificationError as exc:
            return {
                "verified": False, "verification_error": str(exc.verify_message or exc),
                "protocol": "", "cipher_name": "", "cipher_bits": 0, "subject": "", "issuer": "",
                "not_before": "", "not_after": "", "san_count": 0,
            }
    finally:
        raw_sock.close()


def _parse_cert_expiry(not_after: str) -> datetime | None:
    if not not_after:
        return None
    try:
        return datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), tz=timezone.utc)
    except ValueError:
        return None


def _evaluate_tls(target_url: str, info: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if not info.get("verified", False):
        reason = str(info.get("verification_error") or "Certificate validation failed.")
        return [{
            "title": "TLS certificate verification failed", "severity": "High", "type": "Configuration observation",
            "affected_url": target_url, "description": "Server certificate could not be verified using default trust store.",
            "evidence": f"TLS verification error: {reason[:300]}", "method": "Passive IP-pinned TLS handshake",
            "impact": "Clients cannot reliably authenticate the server.", "solution": "Install a valid CA-signed certificate with full chain.",
            "confidence": "High", "module": "ssl_tls",
        }]
    protocol = str(info.get("protocol") or "")
    if protocol in _LEGACY_PROTOCOLS:
        findings.append({
            "title": f"Deprecated TLS protocol negotiated ({protocol})", "severity": "High", "type": "Configuration observation",
            "affected_url": target_url, "description": f"Server negotiated legacy protocol {protocol}.",
            "evidence": f"Negotiated protocol: {protocol}", "method": "Passive IP-pinned TLS handshake",
            "impact": "Legacy TLS/SSL versions have known cryptographic weaknesses.", "solution": "Require TLS 1.2 or TLS 1.3.",
            "confidence": "High", "module": "ssl_tls",
        })
    cipher_name, cipher_bits = str(info.get("cipher_name") or ""), int(info.get("cipher_bits") or 0)
    if cipher_name and (any(tok in cipher_name.upper() for tok in _WEAK_CIPHER_TOKENS) or 0 < cipher_bits < 128):
        findings.append({
            "title": "Weak TLS cipher suite negotiated", "severity": "Medium", "type": "Configuration observation",
            "affected_url": target_url, "description": f"Server negotiated weak cipher ({cipher_name}, {cipher_bits} bits).",
            "evidence": f"Cipher: {cipher_name} ({cipher_bits} bits)", "method": "Passive IP-pinned TLS handshake",
            "impact": "Reduces transport confidentiality.", "solution": "Use modern AEAD cipher suites with PFS.",
            "confidence": "High", "module": "ssl_tls",
        })
    expiry = _parse_cert_expiry(str(info.get("not_after") or ""))
    if expiry is not None:
        days_left = (expiry - datetime.now(timezone.utc)).days
        info["days_until_expiry"] = days_left
        if days_left < 0:
            sev, title = "High", "TLS certificate has expired"
        elif days_left <= 14:
            sev, title = "Medium", "TLS certificate expires within 14 days"
        elif days_left <= 30:
            sev, title = "Low", "TLS certificate expires within 30 days"
        else:
            sev, title = "", ""
        if sev:
            findings.append({
                "title": title, "severity": sev, "type": "Configuration observation",
                "affected_url": target_url, "description": f"Certificate notAfter={info.get('not_after')} ({days_left} days left).",
                "evidence": f"notAfter: {info.get('not_after')}; days_remaining={days_left}", "method": "Passive certificate expiry check",
                "impact": "Expired certificates break client trust.", "solution": "Renew certificate and automate renewal.",
                "confidence": "High", "module": "ssl_tls",
            })
    return findings


def analyze_ssl_tls(ctx: ScanContext, *, tls_inspector: TlsInspectorFn = default_tls_inspector) -> ModuleOutcome:
    from scanner.scan_engine import ModuleOutcome

    parsed = parse_and_validate_url(ctx.target_url)
    if parsed.scheme != "https":
        return ModuleOutcome(
            "done", "Target uses plain HTTP; TLS handshake skipped.",
            {"tls_enabled": False, "findings": [{
                "title": "Target uses unencrypted HTTP (no TLS)", "severity": "Medium", "type": "Configuration observation",
                "affected_url": parsed.url, "description": "Target URL uses plain HTTP rather than HTTPS.",
                "evidence": f"Scheme observed: {parsed.scheme}", "method": "URL scheme inspection",
                "impact": "Traffic may be intercepted or modified in transit.", "solution": "Enable HTTPS and redirect HTTP to HTTPS.",
                "confidence": "High", "module": "ssl_tls",
            }]},
        )
    try:
        pinned_ip = ctx.guard.resolve_and_validate(parsed)
    except BlockedTargetError as exc:
        return ModuleOutcome("failed", f"Blocked by guard ({exc.code}): {exc.message}", {"tls_enabled": True, "findings": []})
    timeout = float(ctx.config.get("HTTP_TIMEOUT_SECONDS", 8.0))
    try:
        info = tls_inspector(pinned_ip, parsed.hostname, parsed.port, timeout)
    except (OSError, ssl.SSLError) as exc:
        return ModuleOutcome("failed", f"TLS handshake failed ({type(exc).__name__}).", {"tls_enabled": True, "pinned_ip": pinned_ip, "findings": []})
    findings = _evaluate_tls(parsed.url, info)
    return ModuleOutcome(
        "done", f"TLS handshake complete: {info.get('protocol') or 'unverified'} via {pinned_ip} ({len(findings)} observation(s)).",
        {"tls_enabled": True, "pinned_ip": pinned_ip, "tls": info, "findings": findings},
    )
EOF
