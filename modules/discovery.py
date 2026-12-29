cat > modules/discovery.py <<'EOF'
"""Authorized bug bounty program discovery adapters and normalization."""

from __future__ import annotations

import hashlib
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

import requests

from database import models

PUBLIC_PLATFORMS: tuple[dict[str, str], ...] = (
    {"key": "hackerone", "label": "HackerOne", "directory_url": "https://hackerone.com/directory/programs"},
    {"key": "bugcrowd", "label": "Bugcrowd", "directory_url": "https://bugcrowd.com/engagements"},
    {"key": "intigriti", "label": "Intigriti", "directory_url": "https://app.intigriti.com/programs"},
    {"key": "google_bug_hunters", "label": "Google Bug Hunters", "directory_url": "https://bughunters.google.com/"},
)
PUBLIC_PLATFORM_KEYS = frozenset(item["key"] for item in PUBLIC_PLATFORMS)


def normalize_platform_key(raw_platform: str) -> str:
    cleaned = (raw_platform or "").strip().lower().replace("-", "_").replace(" ", "_")
    return cleaned if cleaned in PUBLIC_PLATFORM_KEYS else ""


@dataclass(frozen=True)
class ScopeEntry:
    pattern: str
    scope_type: str
    is_excluded: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {"pattern": self.pattern, "scope_type": self.scope_type, "is_excluded": self.is_excluded}


@dataclass(frozen=True)
class ProgramEntry:
    name: str
    platform: str
    program_url: str
    policy_url: str
    rate_limit: float = 1.0
    restrictions: str = ""
    automation_allowed: bool = False
    policy_text: str = ""
    scopes: tuple[ScopeEntry, ...] = field(default_factory=tuple)


def compute_policy_hash(policy_text: str) -> str:
    return hashlib.sha256(" ".join((policy_text or "").split()).encode("utf-8")).hexdigest()


def is_verification_stale(verified_at: str | None, max_age_hours: int = 24) -> bool:
    if not verified_at:
        return True
    try:
        parsed = datetime.fromisoformat(verified_at.replace("Z", "+00:00"))
    except ValueError:
        return True
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) - parsed > timedelta(hours=max_age_hours)


def sample_example_programs() -> list[ProgramEntry]:
    return [
        ProgramEntry(
            name="Example Corp Web (Sample data)",
            platform="sample",
            program_url="https://example.com/security-program",
            policy_url="https://example.com/security-policy",
            rate_limit=2.0,
            restrictions="Sample data for local learning only. No DoS, no brute force, no destructive payloads.",
            automation_allowed=True,
            policy_text="SAMPLE DATA ONLY. Automated low-rate checks allowed at max 2 req/s. Exclude admin.example.com, /logout, /billing/*.",
            scopes=(
                ScopeEntry("example.com", "domain", False),
                ScopeEntry("*.example.com", "wildcard", False),
                ScopeEntry("admin.example.com", "domain", True),
                ScopeEntry("/logout", "path", True),
                ScopeEntry("/billing/*", "path", True),
            ),
        ),
        ProgramEntry(
            name="Example Org Passive (Sample data)",
            platform="sample",
            program_url="https://example.org/disclosure",
            policy_url="https://example.org/disclosure-policy",
            rate_limit=1.0,
            restrictions="Sample data for local learning only. Automated active scanning is NOT permitted.",
            automation_allowed=False,
            policy_text="SAMPLE DATA ONLY. Passive inspection only; automated active scanning is prohibited.",
            scopes=(
                ScopeEntry("example.org", "domain", False),
                ScopeEntry("*.example.org", "wildcard", False),
                ScopeEntry("internal.example.org", "domain", True),
            ),
        ),
    ]


def _classify_h1_scope(asset_type: str, identifier: str) -> ScopeEntry | None:
    kind, ident = (asset_type or "").upper(), (identifier or "").strip()
    if not ident:
        return None
    if kind == "WILDCARD":
        return ScopeEntry(ident, "wildcard")
    if kind == "URL":
        return ScopeEntry(ident, "url")
    if kind == "DOMAIN":
        return ScopeEntry(ident, "domain")
    return None


def fetch_hackerone_programs(api_user: str, api_token: str, *, timeout: float = 10.0, max_programs: int = 25) -> list[ProgramEntry]:
    resp = requests.get(
        "https://api.hackerone.com/v1/hackers/programs",
        auth=(api_user, api_token),
        headers={"Accept": "application/json"},
        params={"page[size]": min(100, max(1, max_programs))},
        timeout=timeout,
    )
    resp.raise_for_status()
    entries: list[ProgramEntry] = []
    for item in resp.json().get("data", [])[:max_programs]:
        attrs = item.get("attributes") or {}
        handle = str(attrs.get("handle") or "").strip()
        if not handle:
            continue
        scopes: list[ScopeEntry] = []
        for scope_obj in item.get("relationships", {}).get("structured_scopes", {}).get("data", []):
            s_attrs = scope_obj.get("attributes") or {}
            entry = _classify_h1_scope(str(s_attrs.get("asset_type") or ""), str(s_attrs.get("asset_identifier") or ""))
            if entry is not None:
                scopes.append(ScopeEntry(entry.pattern, entry.scope_type, not bool(s_attrs.get("eligible_for_submission", False))))
        program_url = f"https://hackerone.com/{handle}"
        entries.append(
            ProgramEntry(
                name=str(attrs.get("name") or handle).strip(),
                platform="hackerone",
                program_url=program_url,
                policy_url=program_url,
                rate_limit=1.0,
                restrictions="Review live program policy before active testing.",
                automation_allowed=False,
                policy_text=str(attrs.get("policy") or ""),
                scopes=tuple(scopes),
            )
        )
    return entries


def refresh_programs(conn: sqlite3.Connection, config: dict[str, Any], *, include_samples: bool | None = None) -> dict[str, Any]:
    env_name = str(config.get("APP_ENV") or "production").lower()
    timeout = float(config.get("HTTP_TIMEOUT_SECONDS", 10))
    h1_user = str(config.get("HACKERONE_API_USER") or "").strip()
    h1_token = str(config.get("HACKERONE_API_TOKEN") or "").strip()
    sources_checked, errors, collected, sample_data_used = [], [], [], False

    if h1_user and h1_token:
        sources_checked.append("hackerone")
        try:
            collected.extend(fetch_hackerone_programs(h1_user, h1_token, timeout=timeout))
        except Exception as exc:
            errors.append(f"hackerone: failed to refresh ({type(exc).__name__}).")

    should_seed = include_samples if include_samples is not None else (env_name != "production" and not sources_checked)
    if should_seed:
        sources_checked.append("sample")
        collected.extend(sample_example_programs())
        sample_data_used = True

    now_iso, upserted = models.utc_now_iso(), 0
    for program in collected:
        pid = models.upsert_program(
            conn,
            name=program.name,
            platform=program.platform,
            program_url=program.program_url,
            policy_url=program.policy_url,
            rate_limit=program.rate_limit,
            restrictions=program.restrictions,
            automation_allowed=program.automation_allowed,
            policy_hash=compute_policy_hash(program.policy_text),
            verified_at=now_iso,
        )
        models.replace_program_scopes(conn, pid, [s.to_dict() for s in program.scopes])
        upserted += 1

    return {"sources_checked": sources_checked, "programs_upserted": upserted, "sample_data_used": sample_data_used, "errors": errors}
EOF
