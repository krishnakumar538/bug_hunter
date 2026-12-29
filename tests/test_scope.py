cat > tests/test_scope.py <<'EOF'
import pytest
from modules.discovery import compute_policy_hash
from modules.scope_validator import evaluate_target
from modules.target_guard import BlockedTargetError, parse_and_validate_url


def _program(automation=True):
    return {
        "id": 1, "name": "Example Program", "platform": "hackerone",
        "program_url": "https://hackerone.com/example",
        "policy_url": "https://hackerone.com/example/policy_scopes",
        "rate_limit": 1.0, "restrictions": "", "automation_allowed": automation,
        "policy_hash": compute_policy_hash("Official policy text here"),
        "verified_at": "2026-12-29T00:00:00+00:00",
    }


def _scopes():
    return [
        {"id": 10, "pattern": "*.example.com", "scope_type": "wildcard", "is_excluded": 0},
        {"id": 11, "pattern": "/admin", "scope_type": "path", "is_excluded": 1},
    ]


def test_rejects_embedded_credentials():
    with pytest.raises(BlockedTargetError):
        parse_and_validate_url("https://user:pass@example.com/")


def test_wildcard_and_lookalike_rules():
    assert evaluate_target("https://api.example.com/", _program(), _scopes(), policy_accepted=True).status == "verified"
    assert evaluate_target("https://example.com/", _program(), _scopes(), policy_accepted=True).status == "blocked"
    assert evaluate_target("https://badexample.com/", _program(), _scopes(), policy_accepted=True).status == "blocked"
    assert evaluate_target("https://example.com.evil.test/", _program(), _scopes(), policy_accepted=True).status == "blocked"


def test_exclusion_overrides_inclusion():
    v = evaluate_target("https://api.example.com/admin/settings", _program(), _scopes(), policy_accepted=True)
    assert v.status == "blocked"


def test_passive_only_when_automation_disallowed():
    v = evaluate_target("https://api.example.com/", _program(automation=False), _scopes(), policy_accepted=True)
    assert v.status == "passive_only"
EOF
