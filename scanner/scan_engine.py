cat > scanner/scan_engine.py <<'EOF'
"""Staged scan orchestrator enforcing scope, policy rechecks, and honest status."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from typing import Any, Callable

from database import models
from modules.active_scanner import run_path_exposure, run_sqli_active, run_xss_active
from modules.asset_intelligence import analyze_asset_intelligence
from modules.cookie_analyzer import analyze_cookies
from modules.passive_scanner import analyze_auth_session, analyze_csrf_indicators, analyze_info_disclosure, analyze_xss_passive
from modules.scope_validator import make_scope_checker, recheck_authorization_for_scan
from modules.security_headers import analyze_security_headers
from modules.ssl_analyzer import analyze_ssl_tls
from modules.target_guard import BlockedTargetError, SafeResponse, ScopeChecker, TargetGuard
from modules.vulnerability_manager import persist_module_findings
from scanner.task_manager import is_cancel_requested


@dataclass(frozen=True)
class ModuleSpec:
    key: str
    label: str
    stage: str


MODULE_PLAN: tuple[ModuleSpec, ...] = (
    ModuleSpec("dns_intel", "Domain & DNS intelligence", "passive"),
    ModuleSpec("ssl_tls", "SSL/TLS analysis", "passive"),
    ModuleSpec("security_headers", "Security headers", "passive"),
    ModuleSpec("cookie_security", "Cookie security", "passive"),
    ModuleSpec("info_disclosure", "Information disclosure", "passive"),
    ModuleSpec("csrf_indicators", "CSRF indicators", "passive"),
    ModuleSpec("auth_session", "Authentication & session review", "passive"),
    ModuleSpec("xss_passive", "XSS indicators (passive)", "passive"),
    ModuleSpec("xss_active", "Permitted XSS check", "active"),
    ModuleSpec("sqli_active", "Permitted SQL injection check", "active"),
    ModuleSpec("path_exposure", "Listed directory/path exposure", "active"),
)


@dataclass
class ModuleOutcome:
    status: str
    message: str = ""
    data: dict[str, Any] = field(default_factory=dict)


@dataclass
class ScanContext:
    scan_id: int
    target_url: str
    mode: str
    guard: TargetGuard
    scope_checker: ScopeChecker | None
    max_rps: float
    program: dict[str, Any] | None
    scopes: list[dict[str, Any]]
    config: dict[str, Any]
    cached_response: SafeResponse | None = None


ModuleHandler = Callable[[ScanContext], ModuleOutcome]

DEFAULT_MODULE_HANDLERS: dict[str, ModuleHandler] = {
    "dns_intel": analyze_asset_intelligence,
    "ssl_tls": analyze_ssl_tls,
    "security_headers": analyze_security_headers,
    "cookie_security": analyze_cookies,
    "info_disclosure": analyze_info_disclosure,
    "csrf_indicators": analyze_csrf_indicators,
    "auth_session": analyze_auth_session,
    "xss_passive": analyze_xss_passive,
    "xss_active": run_xss_active,
    "sqli_active": run_sqli_active,
    "path_exposure": run_path_exposure,
}


def get_planned_checks(mode: str) -> list[dict[str, str]]:
    return [
        {
            "key": spec.key, "label": spec.label, "stage": spec.stage,
            "action": "run" if (spec.stage == "passive" or mode == "authorized_active") else "skip",
            "reason": "Permitted by current mode." if (spec.stage == "passive" or mode == "authorized_active") else "Skipped: requires verified active authorization.",
        }
        for spec in MODULE_PLAN
    ]


def _seed_timeline(conn: sqlite3.Connection, scan_id: int, mode: str) -> None:
    for spec in MODULE_PLAN:
        if spec.stage == "active" and mode != "authorized_active":
            models.upsert_scan_result(conn, scan_id=scan_id, module=spec.key, status="skipped", message="Skipped: passive-only mode (active authorization not verified).")
        else:
            models.upsert_scan_result(conn, scan_id=scan_id, module=spec.key, status="pending", message="Waiting to run.")


def _finalize_status(statuses: list[str], cancelled: bool) -> str:
    if cancelled:
        return "cancelled"
    failed_count = sum(1 for s in statuses if s == "failed")
    done_count = sum(1 for s in statuses if s == "done")
    if failed_count > 0 and done_count == 0 and all(s in {"failed", "skipped"} for s in statuses):
        return "failed"
    if failed_count > 0:
        return "partial"
    return "completed"


def execute_scan_job(
    conn: sqlite3.Connection,
    job: dict[str, Any],
    guard: TargetGuard,
    config: dict[str, Any],
    *,
    handlers: dict[str, ModuleHandler] | None = None,
    live_policy_fetcher: Callable[[dict[str, Any]], str | None] | None = None,
) -> str:
    scan_id, target_url, mode, auth_id = int(job["id"]), str(job["target_url"]), str(job["mode"]), job.get("authorization_id")
    registry = DEFAULT_MODULE_HANDLERS if handlers is None else handlers
    _seed_timeline(conn, scan_id, mode)
    if is_cancel_requested(conn, scan_id):
        models.update_scan_job_status(conn, scan_id, status="cancelled", finished_at=models.utc_now_iso())
        return "cancelled"

    program, scopes, scope_checker = None, [], None
    max_rps = float(config.get("DEFAULT_RATE_LIMIT_RPS", 1.0))

    if mode == "authorized_active":
        auth_record = models.get_authorization_by_id(conn, int(auth_id), user_id=int(job["user_id"])) if auth_id is not None else None
        if auth_record is not None:
            program = models.get_program_by_id(conn, int(auth_record["program_id"]))
            if program is not None:
                scopes = models.get_program_scopes(conn, int(program["id"]))
        verdict = recheck_authorization_for_scan(auth_record, program, scopes, live_policy_fetcher=live_policy_fetcher)
        if verdict.status != "verified":
            models.upsert_scan_result(conn, scan_id=scan_id, module="authorization_recheck", status="failed", message=f"{verdict.code}: {verdict.message}")
            models.update_scan_job_status(conn, scan_id, status="blocked", progress=100, finished_at=models.utc_now_iso())
            return "blocked"
        max_rps = min(max_rps, float(verdict.effective_rate_limit))
        if program is not None:
            scope_checker = make_scope_checker(program, scopes)
    elif auth_id is not None:
        auth_record = models.get_authorization_by_id(conn, int(auth_id), user_id=int(job["user_id"]))
        if auth_record is not None:
            program = models.get_program_by_id(conn, int(auth_record["program_id"]))
            if program is not None:
                scopes = models.get_program_scopes(conn, int(program["id"]))
                scope_checker = make_scope_checker(program, scopes)
                max_rps = min(max_rps, float(program.get("rate_limit") or max_rps))

    models.update_scan_job_status(conn, scan_id, status="running", progress=0)
    context = ScanContext(scan_id, target_url, mode, guard, scope_checker, max_rps, program, scopes, config)
    total_modules = len(MODULE_PLAN)
    recorded_statuses: list[str] = []
    cancelled = False

    for index, spec in enumerate(MODULE_PLAN, start=1):
        if is_cancel_requested(conn, scan_id):
            cancelled = True
            models.upsert_scan_result(conn, scan_id=scan_id, module=spec.key, status="skipped", message="Skipped: scan cancelled by user.")
            recorded_statuses.append("skipped")
            continue
        if spec.stage == "active" and mode != "authorized_active":
            recorded_statuses.append("skipped")
            models.update_scan_job_status(conn, scan_id, status="running", progress=int((index / total_modules) * 100))
            continue
        handler = registry.get(spec.key)
        if handler is None:
            models.upsert_scan_result(conn, scan_id=scan_id, module=spec.key, status="skipped", message="Module implementation not yet installed.")
            recorded_statuses.append("skipped")
            models.update_scan_job_status(conn, scan_id, status="running", progress=int((index / total_modules) * 100))
            continue
        models.upsert_scan_result(conn, scan_id=scan_id, module=spec.key, status="running", message=f"Running {spec.label}...")
        try:
            outcome = handler(context)
            safe_status = outcome.status if outcome.status in {"done", "skipped", "failed"} else "failed"
            raw_findings = outcome.data.get("findings") if isinstance(outcome.data, dict) else None
            result_data = dict(outcome.data) if isinstance(outcome.data, dict) else {}
            if isinstance(raw_findings, list) and raw_findings:
                counts = persist_module_findings(conn, scan_id, raw_findings)
                result_data["findings_saved"] = counts["inserted"]
                result_data["findings_duplicates"] = counts["duplicates"]
                result_data.pop("findings", None)
            models.upsert_scan_result(conn, scan_id=scan_id, module=spec.key, status=safe_status, message=outcome.message, data=result_data)
            recorded_statuses.append(safe_status)
        except BlockedTargetError as exc:
            models.upsert_scan_result(conn, scan_id=scan_id, module=spec.key, status="failed", message=f"Blocked by guard ({exc.code}): {exc.message}")
            recorded_statuses.append("failed")
        except Exception as exc:
            models.upsert_scan_result(conn, scan_id=scan_id, module=spec.key, status="failed", message=f"Module error ({type(exc).__name__}): check worker logs.")
            recorded_statuses.append("failed")
        models.update_scan_job_status(conn, scan_id, status="running", progress=int((index / total_modules) * 100))

    final_status = _finalize_status(recorded_statuses, cancelled=cancelled)
    models.update_scan_job_status(
        conn, scan_id, status=final_status,
        progress=100 if not cancelled else int((sum(1 for s in recorded_statuses if s != "pending") / total_modules) * 100),
        finished_at=models.utc_now_iso(),
    )
    return final_status
EOF
