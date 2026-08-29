-- SentryLab schema
-- Design notes:
--   * audit_log is append-only by convention and hash-chained for tamper evidence.
--   * sessions stores only SHA-256 of the bearer token, never the token itself.
--   * alerts are rule outputs; incidents are correlated groups of alerts.

PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL UNIQUE,
    display_name  TEXT    NOT NULL,
    password_hash TEXT    NOT NULL,
    role          TEXT    NOT NULL CHECK (role IN ('admin', 'user')),
    created_at    TEXT    NOT NULL,
    failed_streak INTEGER NOT NULL DEFAULT 0,
    locked_until  TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    ref            TEXT    NOT NULL UNIQUE,   -- short public handle, safe to log
    token_hash     TEXT    NOT NULL UNIQUE,   -- sha256 of the cookie value
    user_id        INTEGER NOT NULL REFERENCES users (id),
    created_at     TEXT    NOT NULL,
    last_seen_at   TEXT    NOT NULL,
    expires_at     TEXT    NOT NULL,
    bound_ip       TEXT    NOT NULL,
    bound_ua       TEXT    NOT NULL,
    revoked        INTEGER NOT NULL DEFAULT 0,
    revoked_reason TEXT
);

CREATE TABLE IF NOT EXISTS audit_log (
    seq         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,
    actor       TEXT NOT NULL DEFAULT 'anonymous',
    actor_role  TEXT,
    session_ref TEXT,
    src_ip      TEXT,
    user_agent  TEXT,
    method      TEXT,
    path        TEXT,
    event_type  TEXT NOT NULL,
    outcome     TEXT NOT NULL CHECK (outcome IN ('success', 'failure', 'blocked', 'info')),
    details     TEXT NOT NULL DEFAULT '{}',
    source      TEXT NOT NULL DEFAULT 'live' CHECK (source IN ('live', 'simulated')),
    prev_hash   TEXT NOT NULL,
    entry_hash  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_ts     ON audit_log (ts);
CREATE INDEX IF NOT EXISTS idx_audit_actor  ON audit_log (actor, ts);
CREATE INDEX IF NOT EXISTS idx_audit_ip     ON audit_log (src_ip, ts);
CREATE INDEX IF NOT EXISTS idx_audit_type   ON audit_log (event_type, ts);

CREATE TABLE IF NOT EXISTS alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,
    rule_id     TEXT NOT NULL,
    rule_name   TEXT NOT NULL,
    category    TEXT NOT NULL,
    severity    TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    actor       TEXT,
    src_ip      TEXT,
    summary     TEXT NOT NULL,
    evidence    TEXT NOT NULL DEFAULT '[]',   -- JSON array of audit_log.seq
    mitre       TEXT NOT NULL DEFAULT '[]',   -- JSON array of {id, name}
    dedupe_key  TEXT,
    incident_id INTEGER REFERENCES incidents (id)
);

CREATE INDEX IF NOT EXISTS idx_alerts_ts       ON alerts (ts);
CREATE INDEX IF NOT EXISTS idx_alerts_dedupe   ON alerts (dedupe_key, ts);
CREATE INDEX IF NOT EXISTS idx_alerts_incident ON alerts (incident_id);

CREATE TABLE IF NOT EXISTS incidents (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    opened_at       TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    closed_at       TEXT,
    status          TEXT NOT NULL CHECK (status IN ('open', 'contained', 'closed')),
    severity        TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    title           TEXT NOT NULL,
    category        TEXT NOT NULL,
    actor           TEXT,
    correlation_key TEXT NOT NULL,
    analyst_notes   TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_incidents_key ON incidents (correlation_key, status);
