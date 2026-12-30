cd ~/BugHunter

cat > extensions.py <<'EOF'
"""Shared Flask extension instances (bound inside create_app)."""

from __future__ import annotations

from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import LoginManager
from flask_wtf.csrf import CSRFProtect

login_manager = LoginManager()
login_manager.session_protection = "basic"

csrf = CSRFProtect()

limiter = Limiter(
    key_func=get_remote_address,
    default_limits=[],
)
EOF

git add extensions.py
git commit -m "fix: use basic session_protection behind reverse proxies"
git push origin main
