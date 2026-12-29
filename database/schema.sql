cat > database/schema.sql <<'EOF'
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT    NOT NULL,
    email         TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT    NOT NULL,
    role          TEXT    NOT NULL DEFAULT 'researcher'
                          CHECK (role IN ('researcher', 'admin')),
    created_at    TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS programs (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    name               TEXT    NOT NULL,
    platform           TEXT    NOT NULL,
    program_url        TEXT    NOT NULL,
    policy_url         TEXT    NOT NULL,
    rate_limit         REAL    NOT NULL DEFAULT 1.0 CHECK (rate_limit > 0),
    restrictions       TEXT    NOT NULL DEFAULT '',
    automation_allowed INTEGER NOT NULL DEFAULT 0 CHECK (automation_allowed IN (0, 1)),
    policy_hash        TEXT    NOT NULL DEFAULT '',
    verified_at        TEXT,
    UNIQUE (platform, program_url)
);

CREATE TABLE IF NOT EXISTS program_scopes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id  INTEGER NOT NULL,
    pattern     TEXT    NOT NULL,
    scope_type  TEXT    NOT NULL
                        CHECK (scope_type IN ('domain', 'wildcard', 'url', 'path', 'cidr')),
    is_excluded INTEGER NOT NULL DEFAULT 0 CHECK (is_excluded IN (0, 1)),
    FOREIGN KEY (program_id) REFERENCES programs (id) ON DELETE CASCADE,
    UNIQUE (program_id, pattern, scope_type, is_excluded)
);

CREATE TABLE IF NOT EXISTS authorization_records (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id          INTEGER NOT NULL,
    program_id       INTEGER NOT NULL,
    target_url       TEXT    NOT NULL,
    matched_scope_id INTEGER,
    status           TEXT    NOT NULL
                             CHECK (status IN ('verified', 'passive_only', 'blocked', 'expired')),
    policy_hash      TEXT    NOT NULL DEFAULT '',
    accepted_at      TEXT    NOT NULL,
    expires_at       TEXT    NOT NULL,
    FOREIGN KEY (user_id)          REFERENCES users (id)          ON DELETE CASCADE,
    FOREIGN KEY (program_id)       REFERENCES programs (id)       ON DELETE CASCADE,
    FOREIGN KEY (matched_scope_id) REFERENCES program_scopes (id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS scan_jobs (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id          INTEGER NOT NULL,
    authorization_id INTEGER,
    target_url       TEXT    NOT NULL,
    mode             TEXT    NOT NULL
                             CHECK (mode IN ('passive_only', 'authorized_active')),
    status           TEXT    NOT NULL
                             CHECK (status IN (
                                 'queued', 'validating', 'running',
                                 'completed', 'partial', 'blocked',
                                 'failed', 'cancelled'
                             )),
    progress         INTEGER NOT NULL DEFAULT 0
                             CHECK (progress >= 0 AND progress <= 100),
    cancel_requested INTEGER NOT NULL DEFAULT 0
                             CHECK (cancel_requested IN (0, 1)),
    created_at       TEXT    NOT NULL,
    started_at       TEXT,
    finished_at      TEXT,
    FOREIGN KEY (user_id)          REFERENCES users (id)                 ON DELETE CASCADE,
    FOREIGN KEY (authorization_id) REFERENCES authorization_records (id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS scan_results (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id   INTEGER NOT NULL,
    module    TEXT    NOT NULL,
    status    TEXT    NOT NULL
                      CHECK (status IN ('pending', 'running', 'done', 'skipped', 'failed')),
    message   TEXT    NOT NULL DEFAULT '',
    data_json TEXT    NOT NULL DEFAULT '{}',
    FOREIGN KEY (scan_id) REFERENCES scan_jobs (id) ON DELETE CASCADE,
    UNIQUE (scan_id, module)
);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id           INTEGER NOT NULL,
    fingerprint       TEXT    NOT NULL,
    title             TEXT    NOT NULL,
    severity          TEXT    NOT NULL
                              CHECK (severity IN ('Critical', 'High', 'Medium', 'Low', 'Informational')),
    type              TEXT    NOT NULL
                              CHECK (type IN (
                                  'Confirmed',
                                  'Potential indicator',
                                  'Configuration observation'
                              )),
    affected_url      TEXT    NOT NULL,
    description       TEXT    NOT NULL,
    evidence          TEXT    NOT NULL DEFAULT '',
    method            TEXT    NOT NULL DEFAULT '',
    impact            TEXT    NOT NULL DEFAULT '',
    solution          TEXT    NOT NULL DEFAULT '',
    confidence        TEXT    NOT NULL DEFAULT 'Medium'
                              CHECK (confidence IN ('High', 'Medium', 'Low')),
    validation_status TEXT    NOT NULL DEFAULT 'Open'
                              CHECK (validation_status IN (
                                  'Open', 'Needs review', 'Confirmed',
                                  'False positive', 'Accepted risk', 'Fixed'
                              )),
    module            TEXT    NOT NULL DEFAULT '',
    validation_note   TEXT    NOT NULL DEFAULT '',
    created_at        TEXT    NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scan_jobs (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS reports (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id    INTEGER NOT NULL,
    file_path  TEXT    NOT NULL UNIQUE,
    sha256     TEXT    NOT NULL,
    created_at TEXT    NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scan_jobs (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS activity_logs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER,
    action     TEXT    NOT NULL,
    detail     TEXT    NOT NULL DEFAULT '',
    ip         TEXT    NOT NULL DEFAULT '',
    created_at TEXT    NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE SET NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_vuln_scan_fingerprint
    ON vulnerabilities (scan_id, fingerprint);
CREATE INDEX IF NOT EXISTS idx_program_scopes_program ON program_scopes (program_id);
CREATE INDEX IF NOT EXISTS idx_auth_records_user_target ON authorization_records (user_id, target_url);
CREATE INDEX IF NOT EXISTS idx_scan_jobs_user_created ON scan_jobs (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scan_jobs_status ON scan_jobs (status);
CREATE INDEX IF NOT EXISTS idx_scan_results_scan ON scan_results (scan_id);
CREATE INDEX IF NOT EXISTS idx_vuln_scan_severity ON vulnerabilities (scan_id, severity);
CREATE INDEX IF NOT EXISTS idx_reports_scan ON reports (scan_id);
CREATE INDEX IF NOT EXISTS idx_activity_logs_created ON activity_logs (created_at DESC);
EOF
