# bug_hunter
# BugHunter

Authorization-first web platform for discovering public bug bounty programs,
verifying target scope, running permitted security checks, triaging
evidence-based findings, and generating PDF reports.

> **Authorized use only.** Never test targets without explicit written
> permission and verified program scope.

## Current Status
- **M1 complete:** project skeleton, environment configuration, production
  guardrails (`LAB_TARGETS` refused in production), rotating redacted logging,
  security headers, unified JSON/HTML error handlers, `/health`, and smoke tests.

## Quick Start (Kali Linux)
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Edit .env and set SECRET_KEY to a random 64-hex string:
# python3 -c "import secrets; print(secrets.token_hex(32))"
pytest -v
flask --app app run --debug --host 127.0.0.1 --port 5000
```

Visit `http://127.0.0.1:5000/` and `http://127.0.0.1:5000/health`.
