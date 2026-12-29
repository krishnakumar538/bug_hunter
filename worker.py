cat > worker.py <<'EOF'
"""Background worker process that executes queued BugHunter scan jobs from SQLite."""

from __future__ import annotations

import argparse
import logging
import signal
import time
from typing import Any

from config import build_config
from database.db import init_db, open_connection
from modules.target_guard import TargetGuard
from scanner.scan_engine import execute_scan_job
from scanner.task_manager import claim_next_job, recover_stale_jobs

_STOP = False
logger = logging.getLogger("bughunter.worker")


def _handle_signal(_signum: int, _frame: Any) -> None:
    global _STOP
    _STOP = True
    logger.info("Shutdown signal received; stopping after current job.")


def build_guard(config: dict[str, Any]) -> TargetGuard:
    return TargetGuard(
        app_env=str(config["APP_ENV"]),
        lab_targets=tuple(config.get("LAB_TARGETS") or ()),
        timeout_seconds=float(config.get("HTTP_TIMEOUT_SECONDS", 10)),
        max_response_bytes=int(config.get("MAX_RESPONSE_BYTES", 2_097_152)),
        default_rate_limit_rps=float(config.get("DEFAULT_RATE_LIMIT_RPS", 1.0)),
    )


def run_worker(*, once: bool = False, poll_interval: float = 1.0) -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    config = build_config()
    db_path = config["DATABASE_PATH"]
    init_db(db_path)
    guard = build_guard(config)

    conn = open_connection(db_path)
    try:
        recovered = recover_stale_jobs(conn)
        if recovered:
            logger.warning("Recovered %d interrupted scan job(s) as failed.", recovered)

        logger.info("BugHunter worker started (env=%s).", config["APP_ENV"])
        while not _STOP:
            job = claim_next_job(conn)
            if job is None:
                if once:
                    logger.info("No queued jobs found; exiting (--once).")
                    return
                time.sleep(poll_interval)
                continue

            scan_id = int(job["id"])
            logger.info("Starting scan job id=%d mode=%s", scan_id, job["mode"])
            final_status = execute_scan_job(conn, job, guard, config)
            logger.info("Finished scan job id=%d status=%s", scan_id, final_status)
            if once:
                return
    finally:
        conn.close()
        logger.info("BugHunter worker stopped.")


def main() -> None:
    parser = argparse.ArgumentParser(description="BugHunter background scan worker")
    parser.add_argument("--once", action="store_true", help="Process at most one job and exit")
    parser.add_argument("--poll", type=float, default=1.0, help="Polling interval in seconds")
    args = parser.parse_args()
    run_worker(once=args.once, poll_interval=max(0.2, args.poll))


if __name__ == "__main__":
    main()
EOF
