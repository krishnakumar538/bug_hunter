cat > modules/asset_intelligence.py <<'EOF'
"""Passive domain, DNS record, and HTTP server intelligence module (M8)."""

from __future__ import annotations

import ipaddress
from typing import TYPE_CHECKING, Any, Callable

import dns.exception
import dns.resolver

from modules.target_guard import BlockedTargetError, TargetGuardError, is_blocked_ip, parse_and_validate_url

if TYPE_CHECKING:
    from scanner.scan_engine import ModuleOutcome, ScanContext

RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT")
DnsQueryFn = Callable[[str, str], list[str]]


def _is_ip_literal(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def default_dns_query(hostname: str, record_type: str) -> list[str]:
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3.0
    resolver.lifetime = 5.0
    try:
        answers = resolver.resolve(hostname, record_type, raise_on_no_answer=False)
        if answers.rrset is None:
            return []
        return sorted({rdata.to_text().strip('"') for rdata in answers.rrset})
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return []
    except dns.exception.DNSException as exc:
        raise RuntimeError(f"DNS query failed for {record_type}: {type(exc).__name__}") from exc


def _safe_is_blocked_ip(candidate: str) -> bool:
    try:
        return is_blocked_ip(candidate)
    except BlockedTargetError:
        return False


def _build_dns_findings(
    target_url: str, hostname: str, records: dict[str, list[str]], dmarc_records: list[str], is_lab_ip: bool
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    mx = records.get("MX", [])
    txt = records.get("TXT", [])
    if mx and not any("v=spf1" in r.lower() for r in txt):
        findings.append({
            "title": "Missing SPF record on mail-enabled domain", "severity": "Low", "type": "Configuration observation",
            "affected_url": target_url, "description": f"{hostname} publishes MX records but no SPF policy (v=spf1).",
            "evidence": f"MX present: {', '.join(mx[:3])}; SPF missing.", "method": "Passive DNS TXT/MX lookup",
            "impact": "Increases email spoofing risk.", "solution": "Publish a valid SPF TXT record.",
            "confidence": "High", "module": "dns_intel",
        })
    if mx and not any("v=dmarc1" in r.lower() for r in dmarc_records):
        findings.append({
            "title": "Missing DMARC record on mail-enabled domain", "severity": "Informational", "type": "Configuration observation",
            "affected_url": target_url, "description": f"{hostname} publishes MX records but no _dmarc.{hostname} policy.",
            "evidence": f"_dmarc.{hostname} TXT lookup returned no v=DMARC1 record.", "method": "Passive DNS _dmarc TXT lookup",
            "impact": "Mail receivers lack spoofing enforcement policy.", "solution": "Publish a _dmarc TXT record.",
            "confidence": "High", "module": "dns_intel",
        })
    if not is_lab_ip:
        internal_ips = [ip for ip in (*records.get("A", []), *records.get("AAAA", [])) if _safe_is_blocked_ip(ip)]
        if internal_ips:
            findings.append({
                "title": "Public DNS record resolves to non-public IP address", "severity": "Low", "type": "Configuration observation",
                "affected_url": target_url, "description": f"DNS lookup for {hostname} returned non-public IP(s). BugHunter refused to connect.",
                "evidence": f"Resolved non-public IP(s): {', '.join(internal_ips[:5])}", "method": "Passive DNS A/AAAA resolution check",
                "impact": "May expose internal addressing topology.", "solution": "Remove internal IP records from public DNS.",
                "confidence": "High", "module": "dns_intel",
            })
    return findings


def analyze_asset_intelligence(ctx: ScanContext, *, dns_query: DnsQueryFn = default_dns_query) -> ModuleOutcome:
    from scanner.scan_engine import ModuleOutcome

    parsed = parse_and_validate_url(ctx.target_url)
    hostname = parsed.hostname
    literal_ip = _is_ip_literal(hostname)
    records: dict[str, list[str]] = {rt: [] for rt in RECORD_TYPES}
    dmarc_records: list[str] = []
    dns_errors: list[str] = []

    if not literal_ip:
        for rt in RECORD_TYPES:
            try:
                records[rt] = dns_query(hostname, rt)
            except Exception as exc:
                dns_errors.append(f"{rt}: {type(exc).__name__}")
        try:
            dmarc_records = dns_query(f"_dmarc.{hostname}", "TXT")
        except Exception as exc:
            dns_errors.append(f"DMARC: {type(exc).__name__}")

    findings = [] if literal_ip else _build_dns_findings(ctx.target_url, hostname, records, dmarc_records, False)
    server_info: dict[str, Any] = {}
    http_error = ""
    try:
        response = ctx.guard.request(ctx.target_url, method="GET", scope_checker=ctx.scope_checker, max_rps=ctx.max_rps)
        ctx.cached_response = response
        server_info = {
            "final_url": response.url, "status_code": response.status_code, "pinned_ip": response.pinned_ip,
            "redirect_hops": len(response.redirect_chain), "server": response.get_header("Server"),
            "x_powered_by": response.get_header("X-Powered-By"), "content_type": response.get_header("Content-Type"),
            "body_bytes": len(response.body),
        }
    except TargetGuardError as exc:
        http_error = f"{exc.code}: {exc.message}"

    data = {"hostname": hostname, "literal_ip": literal_ip, "dns_records": records, "dmarc_records": dmarc_records, "dns_errors": dns_errors, "server_info": server_info, "findings": findings}
    if http_error:
        return ModuleOutcome("failed", f"Baseline HTTP request failed ({http_error}).", data)
    dns_note = "Literal IP (DNS skipped)" if literal_ip else f"DNS records collected ({sum(len(v) for v in records.values())} entries)"
    if dns_errors:
        dns_note += f", {len(dns_errors)} query error(s)"
    return ModuleOutcome("done", f"{dns_note}; HTTP {server_info['status_code']} via {server_info['pinned_ip']}.", data)
EOF
