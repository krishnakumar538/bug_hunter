cat > modules/scope_validator.py <<'EOF'
"""Default-deny scope matching, policy verification, and Scope Gate engine."""

from __future__ import annotations

import ipaddress
import posixpath
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from urllib.parse import unquote, urlsplit

from modules.discovery import compute_policy_hash, is_verification_stale
from modules.target_guard import BlockedTargetError, ParsedTarget, ScopeChecker, normalize_hostname, parse_and_validate_url

_STANDARD_WEB_PORTS = frozenset({80, 443})
DEFAULT_AUTH_TTL_HOURS = 24


@dataclass(frozen=True)
class GateCheckpoint:
    key: str
    label: str
    status: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {"key": self.key, "label": self.label, "status": self.status, "detail": self.detail}


@dataclass(frozen=True)
class ScopeVerdict:
    status: str
    mode: str
    target_url: str
    code: str
    message: str
    matched_scope_id: int | None = None
    matched_pattern: str = ""
    excluded_pattern: str = ""
    policy_hash: str = ""
    effective_rate_limit: float = 1.0
    checkpoints: tuple[GateCheckpoint, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status, "mode": self.mode, "target_url": self.target_url,
            "code": self.code, "message": self.message, "matched_scope_id": self.matched_scope_id,
            "matched_pattern": self.matched_pattern, "excluded_pattern": self.excluded_pattern,
            "policy_hash": self.policy_hash, "effective_rate_limit": self.effective_rate_limit,
            "checkpoints": [cp.to_dict() for cp in self.checkpoints],
        }


def normalize_path(raw_path: str) -> str:
    path = raw_path or "/"
    for _ in range(2):
        decoded = unquote(path)
        if decoded == path:
            break
        path = decoded
    if not path.startswith("/"):
        path = f"/{path}"
    normalized = posixpath.normpath(path)
    if not normalized.startswith("/"):
        normalized = f"/{normalized}"
    if path.endswith("/") and normalized != "/":
        normalized = f"{normalized}/"
    return normalized


def _match_domain(hostname: str, pattern: str) -> bool:
    try:
        return hostname == normalize_hostname(pattern)
    except BlockedTargetError:
        return False


def _match_wildcard(hostname: str, pattern: str) -> bool:
    cleaned = pattern.strip().rstrip(".").lower()
    if not cleaned.startswith("*."):
        return False
    base_raw = cleaned[2:]
    if not base_raw or "*" in base_raw:
        return False
    try:
        base = normalize_hostname(base_raw)
    except BlockedTargetError:
        return False
    return hostname != base and hostname.endswith(f".{base}")


def _match_path_pattern(target_path: str, pattern: str) -> bool:
    norm_target = normalize_path(target_path)
    raw = (pattern or "").strip()
    if not raw:
        return False
    if raw.endswith("/*"):
        prefix = normalize_path(raw[:-2])
        if prefix == "/":
            return True
        clean = prefix.rstrip("/")
        return norm_target == clean or norm_target.startswith(f"{clean}/")
    norm_pat = normalize_path(raw).rstrip("/") or "/"
    if norm_pat == "/":
        return norm_target == "/"
    return norm_target == norm_pat or norm_target.startswith(f"{norm_pat}/")


def _match_url_pattern(target: ParsedTarget, pattern: str) -> bool:
    raw = pattern.strip()
    parts = urlsplit(raw)
    if not parts.scheme or not parts.hostname or parts.scheme.lower() != target.scheme:
        return False
    try:
        pat_host = normalize_hostname(parts.hostname)
    except BlockedTargetError:
        return False
    if pat_host.startswith("*."):
        if not _match_wildcard(target.hostname, pat_host):
            return False
    elif target.hostname != pat_host:
        return False
    default_port = 443 if parts.scheme.lower() == "https" else 80
    if target.port != (parts.port if parts.port is not None else default_port):
        return False
    pat_path = parts.path or "/"
    if pat_path == "/" and not raw.endswith("/*"):
        return True
    return _match_path_pattern(urlsplit(target.url).path or "/", pat_path)


def _match_cidr(hostname: str, pattern: str) -> bool:
    try:
        return ipaddress.ip_address(hostname) in ipaddress.ip_network(pattern.strip(), strict=False)
    except ValueError:
        return False


def scope_entry_matches(target: ParsedTarget, scope: dict[str, Any]) -> bool:
    scope_type = str(scope.get("scope_type") or "").strip().lower()
    pattern = str(scope.get("pattern") or "").strip()
    if not pattern:
        return False
    target_path = urlsplit(target.url).path or "/"
    if scope_type == "domain":
        return _match_domain(target.hostname, pattern) and target.port in _STANDARD_WEB_PORTS
    if scope_type == "wildcard":
        return _match_wildcard(target.hostname, pattern) and target.port in _STANDARD_WEB_PORTS
    if scope_type == "url":
        return _match_url_pattern(target, pattern)
    if scope_type == "path":
        return _match_path_pattern(target_path, pattern)
    if scope_type == "cidr":
        return _match_cidr(target.hostname, pattern)
    return False


def _match_inclusion_and_exclusion(
    target: ParsedTarget, scopes: list[dict[str, Any]]
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    for exc_scope in (s for s in scopes if s.get("is_excluded")):
        if scope_entry_matches(target, exc_scope):
            return None, exc_scope
    for inc_scope in (s for s in scopes if not s.get("is_excluded")):
        if scope_entry_matches(target, inc_scope):
            return inc_scope, None
    return None, None


def evaluate_target(
    target_url: str,
    program: dict[str, Any] | None,
    scopes: list[dict[str, Any]],
    *,
    policy_accepted: bool = False,
    requested_rate_limit: float | None = None,
    max_policy_age_hours: int = 24,
) -> ScopeVerdict:
    try:
        target = parse_and_validate_url(target_url)
    except BlockedTargetError as exc:
        return ScopeVerdict(
            "blocked", "blocked", (target_url or "").strip(), exc.code, exc.message,
            checkpoints=(
                GateCheckpoint("url_valid", "URL valid", "failed", exc.message),
                GateCheckpoint("policy_retrieved", "Policy retrieved", "waiting", "Skipped"),
                GateCheckpoint("in_scope", "In scope", "waiting", "Skipped"),
                GateCheckpoint("tests_permitted", "Tests permitted", "waiting", "Skipped"),
            ),
        )
    cp_url = GateCheckpoint("url_valid", "URL valid", "passed", f"Normalized: {target.url}")
    if program is None:
        return ScopeVerdict(
            "blocked", "blocked", target.url, "NO_PROGRAM", "Select a program before verifying authorization.",
            checkpoints=(
                cp_url,
                GateCheckpoint("policy_retrieved", "Policy retrieved", "failed", "No program selected."),
                GateCheckpoint("in_scope", "In scope", "waiting", "Skipped"),
                GateCheckpoint("tests_permitted", "Tests permitted", "waiting", "Skipped"),
            ),
        )
    policy_hash = str(program.get("policy_hash") or "").strip()
    stale = is_verification_stale(program.get("verified_at"), max_age_hours=max_policy_age_hours)
    program_rate = max(0.1, float(program.get("rate_limit") or 1.0))
    effective_rate = min(program_rate, max(0.1, float(requested_rate_limit))) if requested_rate_limit is not None else program_rate
    if not policy_hash:
        return ScopeVerdict(
            "blocked", "blocked", target.url, "POLICY_MISSING",
            "Program policy hash is missing. Refresh or recheck policy before testing.",
            effective_rate_limit=effective_rate,
            checkpoints=(
                cp_url,
                GateCheckpoint("policy_retrieved", "Policy retrieved", "failed", "Policy hash missing."),
                GateCheckpoint("in_scope", "In scope", "waiting", "Skipped"),
                GateCheckpoint("tests_permitted", "Tests permitted", "waiting", "Skipped"),
            ),
        )
    cp_policy = GateCheckpoint(
        "policy_retrieved", "Policy retrieved", "passed" if not stale else "passive_only",
        f"Policy hash older than {max_policy_age_hours}h." if stale else f"Verified policy hash {policy_hash[:12]}…",
    )
    matched_inc, matched_exc = _match_inclusion_and_exclusion(target, scopes)
    if matched_exc is not None:
        exc_pat = str(matched_exc.get("pattern") or "")
        return ScopeVerdict(
            "blocked", "blocked", target.url, "EXCLUDED_SCOPE", f"Target matches excluded scope rule: {exc_pat}.",
            excluded_pattern=exc_pat, policy_hash=policy_hash, effective_rate_limit=effective_rate,
            checkpoints=(cp_url, cp_policy, GateCheckpoint("in_scope", "In scope", "failed", f"Excluded by {exc_pat}"), GateCheckpoint("tests_permitted", "Tests permitted", "failed", "Blocked by exclusion")),
        )
    if matched_inc is None:
        return ScopeVerdict(
            "blocked", "blocked", target.url, "OUT_OF_SCOPE", "Target does not match any eligible in-scope rule for this program.",
            policy_hash=policy_hash, effective_rate_limit=effective_rate,
            checkpoints=(cp_url, cp_policy, GateCheckpoint("in_scope", "In scope", "failed", "No matching inclusion rule."), GateCheckpoint("tests_permitted", "Tests permitted", "failed", "Default is deny.")),
        )
    inc_id = int(matched_inc["id"]) if matched_inc.get("id") is not None else None
    inc_pat = str(matched_inc.get("pattern") or "")
    cp_scope = GateCheckpoint("in_scope", "In scope", "passed", f"Matched: {inc_pat}")
    if stale:
        return ScopeVerdict(
            "passive_only", "passive_only", target.url, "POLICY_STALE",
            "Program policy verification is stale. Active tests blocked; recheck policy.",
            matched_scope_id=inc_id, matched_pattern=inc_pat, policy_hash=policy_hash, effective_rate_limit=effective_rate,
            checkpoints=(cp_url, cp_policy, cp_scope, GateCheckpoint("tests_permitted", "Tests permitted", "passive_only", "Stale policy — passive checks only.")),
        )
    if not bool(program.get("automation_allowed")):
        return ScopeVerdict(
            "passive_only", "passive_only", target.url, "AUTOMATION_NOT_ALLOWED",
            "Program policy does not permit automated active scanning. Passive checks only.",
            matched_scope_id=inc_id, matched_pattern=inc_pat, policy_hash=policy_hash, effective_rate_limit=effective_rate,
            checkpoints=(cp_url, cp_policy, cp_scope, GateCheckpoint("tests_permitted", "Tests permitted", "passive_only", "Active scanning prohibited by policy.")),
        )
    if not policy_accepted:
        return ScopeVerdict(
            "passive_only", "passive_only", target.url, "POLICY_NOT_ACCEPTED",
            "Read the program policy and confirm acceptance before running active tests.",
            matched_scope_id=inc_id, matched_pattern=inc_pat, policy_hash=policy_hash, effective_rate_limit=effective_rate,
            checkpoints=(cp_url, cp_policy, cp_scope, GateCheckpoint("tests_permitted", "Tests permitted", "passive_only", "Awaiting policy acceptance.")),
        )
    return ScopeVerdict(
        "verified", "authorized_active", target.url, "AUTHORIZED",
        "Target is in scope and policy permits low-rate automated checks.",
        matched_scope_id=inc_id, matched_pattern=inc_pat, policy_hash=policy_hash, effective_rate_limit=effective_rate,
        checkpoints=(cp_url, cp_policy, cp_scope, GateCheckpoint("tests_permitted", "Tests permitted", "passed", f"Permitted (max {effective_rate:g} req/s).")),
    )


def recheck_authorization_for_scan(
    auth_record: dict[str, Any] | None,
    program: dict[str, Any] | None,
    scopes: list[dict[str, Any]],
    *,
    live_policy_fetcher: Callable[[dict[str, Any]], str | None] | None = None,
) -> ScopeVerdict:
    if auth_record is None or program is None:
        return ScopeVerdict("blocked", "blocked", "", "MISSING_AUTHORIZATION", "No authorization record found for active scanning.")
    target_url = str(auth_record.get("target_url") or "")
    try:
        expires_at = datetime.fromisoformat(str(auth_record.get("expires_at") or "").replace("Z", "+00:00"))
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
    except ValueError:
        expires_at = datetime.min.replace(tzinfo=timezone.utc)
    if datetime.now(timezone.utc) >= expires_at:
        return ScopeVerdict("expired", "blocked", target_url, "AUTHORIZATION_EXPIRED", "Authorization record has expired. Re-verify the target before scanning.")
    recorded_hash = str(auth_record.get("policy_hash") or "")
    current_hash = str(program.get("policy_hash") or "")
    if live_policy_fetcher is not None:
        try:
            fetched_text = live_policy_fetcher(program)
        except Exception:
            fetched_text = None
        if not fetched_text:
            return ScopeVerdict("blocked", "blocked", target_url, "POLICY_UNREACHABLE", "Could not retrieve live policy. Active tests blocked.")
        current_hash = compute_policy_hash(fetched_text)
    if not recorded_hash or recorded_hash != current_hash:
        return ScopeVerdict("blocked", "blocked", target_url, "POLICY_CHANGED", "Program policy changed since acceptance. Re-read and re-verify before active tests.")
    return evaluate_target(target_url, program, scopes, policy_accepted=auth_record.get("status") == "verified")


def make_scope_checker(program: dict[str, Any], scopes: list[dict[str, Any]]) -> ScopeChecker:
    def check(candidate_url: str) -> None:
        target = parse_and_validate_url(candidate_url)
        matched_inc, matched_exc = _match_inclusion_and_exclusion(target, scopes)
        if matched_exc is not None:
            raise BlockedTargetError("EXCLUDED_SCOPE", f"Redirect blocked: matches exclusion {matched_exc.get('pattern')}.")
        if matched_inc is None:
            raise BlockedTargetError("OUT_OF_SCOPE", f"Redirect blocked: {target.url} is outside program scope.")
    return check


def default_expiry_iso(hours: int = DEFAULT_AUTH_TTL_HOURS) -> str:
    return (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat()
EOF
