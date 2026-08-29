"""Detection rules.

The sensor layer (auth.py, app.py) writes plain observations to the audit log
and makes no judgements. This module turns those observations into alerts.
Keeping the two apart means a rule can be retuned, or replayed over historical
data, without touching the application code that produced the evidence.

Each rule is evaluated against the event that just landed, and looks backwards
over a time window for corroborating entries. Every alert carries the sequence
numbers it was derived from, so an analyst can always pivot from a conclusion
back to the raw records that support it.
"""

import json
from dataclasses import dataclass, field

from db import execute, query, shift

# --- tuning ------------------------------------------------------------------
# Thresholds live here rather than inline so they are reviewable in one place.
THRESHOLDS = {
    "guess_failures": 5,       # failed logins against one account ...
    "guess_window": 300,       # ... within this many seconds
    "spray_accounts": 3,       # distinct accounts probed from one IP ...
    "spray_window": 600,       # ... within this many seconds
    "enum_attempts": 4,        # login attempts naming unknown accounts
    "enum_window": 600,
    "compromise_window": 900,  # look-back for failures preceding a success
    "forced_paths": 3,         # distinct admin paths refused to one actor ...
    "forced_window": 600,      # ... within this many seconds
    "concurrent_window": 300,  # simultaneous sessions from different origins
    "default_cooldown": 120,   # suppress identical alerts for this long
}

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass
class Alert:
    rule_id: str
    rule_name: str
    category: str
    severity: str
    summary: str
    actor: str | None = None
    src_ip: str | None = None
    evidence: list = field(default_factory=list)
    mitre: list = field(default_factory=list)
    dedupe_key: str = ""
    cooldown: int = THRESHOLDS["default_cooldown"]


RULES = []


def rule(fn):
    RULES.append(fn)
    return fn


def _detail(row, key, default=None):
    try:
        return json.loads(row["details"]).get(key, default)
    except (TypeError, ValueError):
        return default


# --- credential attack rules -------------------------------------------------

@rule
def auth_001_password_guessing(event):
    """Repeated failures against a single account."""
    if event["event_type"] != "auth.login.failure":
        return None
    username = _detail(event, "username", "")
    if not username:
        return None

    rows = query(
        """SELECT seq FROM audit_log
           WHERE event_type = 'auth.login.failure'
             AND json_extract(details, '$.username') = ?
             AND ts >= ? AND seq <= ?
           ORDER BY seq""",
        (username, shift(event["ts"], THRESHOLDS["guess_window"]), event["seq"]),
    )
    if len(rows) < THRESHOLDS["guess_failures"]:
        return None

    return Alert(
        rule_id="AUTH-001",
        rule_name="Password guessing against a single account",
        category="Credential Access",
        severity="high",
        actor=username,
        src_ip=event["src_ip"],
        summary=(
            f"{len(rows)} failed sign-ins for '{username}' within "
            f"{THRESHOLDS['guess_window'] // 60} minutes."
        ),
        evidence=[r["seq"] for r in rows],
        mitre=[{"id": "T1110.001", "name": "Brute Force: Password Guessing"}],
        dedupe_key=f"AUTH-001:{username}",
    )


@rule
def auth_002_password_spraying(event):
    """One origin trying a few passwords across many accounts."""
    if event["event_type"] != "auth.login.failure":
        return None
    ip = event["src_ip"]
    if not ip:
        return None

    rows = query(
        """SELECT seq, json_extract(details, '$.username') AS username
           FROM audit_log
           WHERE event_type = 'auth.login.failure'
             AND src_ip = ? AND ts >= ? AND seq <= ?
           ORDER BY seq""",
        (ip, shift(event["ts"], THRESHOLDS["spray_window"]), event["seq"]),
    )
    accounts = {r["username"] for r in rows if r["username"]}
    if len(accounts) < THRESHOLDS["spray_accounts"]:
        return None

    return Alert(
        rule_id="AUTH-002",
        rule_name="Password spraying from a single origin",
        category="Credential Access",
        severity="high",
        actor=event["actor"],
        src_ip=ip,
        summary=(
            f"{ip} attempted sign-in against {len(accounts)} distinct accounts "
            f"({', '.join(sorted(accounts)[:6])}) in "
            f"{THRESHOLDS['spray_window'] // 60} minutes."
        ),
        evidence=[r["seq"] for r in rows],
        mitre=[{"id": "T1110.003", "name": "Brute Force: Password Spraying"}],
        dedupe_key=f"AUTH-002:{ip}",
    )


@rule
def auth_003_success_after_failures(event):
    """A success arriving on the heels of a failure burst is the moment an
    attempted compromise may have become an actual one."""
    if event["event_type"] != "auth.login.success":
        return None
    username = event["actor"]

    rows = query(
        """SELECT seq FROM audit_log
           WHERE event_type = 'auth.login.failure'
             AND json_extract(details, '$.username') = ?
             AND ts >= ? AND seq < ?
           ORDER BY seq""",
        (username, shift(event["ts"], THRESHOLDS["compromise_window"]), event["seq"]),
    )
    if len(rows) < THRESHOLDS["guess_failures"]:
        return None

    return Alert(
        rule_id="AUTH-003",
        rule_name="Successful sign-in immediately after a failure burst",
        category="Credential Access",
        severity="critical",
        actor=username,
        src_ip=event["src_ip"],
        summary=(
            f"'{username}' signed in successfully from {event['src_ip']} after "
            f"{len(rows)} failures in the preceding "
            f"{THRESHOLDS['compromise_window'] // 60} minutes. Treat the account as compromised "
            "until proven otherwise."
        ),
        evidence=[r["seq"] for r in rows] + [event["seq"]],
        mitre=[
            {"id": "T1110", "name": "Brute Force"},
            {"id": "T1078", "name": "Valid Accounts"},
        ],
        dedupe_key=f"AUTH-003:{username}",
    )


@rule
def auth_004_account_enumeration(event):
    """Attempts naming accounts that do not exist."""
    if event["event_type"] != "auth.login.failure":
        return None
    if _detail(event, "reason") != "unknown_account":
        return None
    ip = event["src_ip"]

    rows = query(
        """SELECT seq FROM audit_log
           WHERE event_type = 'auth.login.failure'
             AND src_ip = ?
             AND json_extract(details, '$.reason') = 'unknown_account'
             AND ts >= ? AND seq <= ?
           ORDER BY seq""",
        (ip, shift(event["ts"], THRESHOLDS["enum_window"]), event["seq"]),
    )
    if len(rows) < THRESHOLDS["enum_attempts"]:
        return None

    return Alert(
        rule_id="AUTH-004",
        rule_name="Account enumeration",
        category="Discovery",
        severity="medium",
        actor=event["actor"],
        src_ip=ip,
        summary=f"{ip} named {len(rows)} accounts that do not exist. Consistent with username discovery.",
        evidence=[r["seq"] for r in rows],
        mitre=[{"id": "T1589.002", "name": "Gather Victim Identity Information: Email Addresses"}],
        dedupe_key=f"AUTH-004:{ip}",
    )


# --- session integrity rules -------------------------------------------------

@rule
def sess_001_origin_change(event):
    """A live session suddenly presenting from a different network origin."""
    if event["event_type"] != "session.origin_change":
        return None
    return Alert(
        rule_id="SESS-001",
        rule_name="Session presented from a new origin",
        category="Defense Evasion",
        severity="high",
        actor=event["actor"],
        src_ip=event["src_ip"],
        summary=(
            f"Session {event['session_ref']} was issued to "
            f"{_detail(event, 'bound_ip')} but is now presenting from "
            f"{_detail(event, 'observed_ip')}. Consistent with a stolen session cookie."
        ),
        evidence=[event["seq"]],
        mitre=[{"id": "T1550.004", "name": "Use Alternate Authentication Material: Web Session Cookie"}],
        dedupe_key=f"SESS-001:{event['session_ref']}",
    )


@rule
def sess_002_fingerprint_change(event):
    """Same session, different client software."""
    if event["event_type"] != "session.fingerprint_change":
        return None
    return Alert(
        rule_id="SESS-002",
        rule_name="Session client fingerprint changed",
        category="Defense Evasion",
        severity="medium",
        actor=event["actor"],
        src_ip=event["src_ip"],
        summary=(
            f"Session {event['session_ref']} changed user agent mid-session. "
            "Benign causes exist (browser update), so this is corroborating rather than conclusive."
        ),
        evidence=[event["seq"]],
        mitre=[{"id": "T1550.004", "name": "Use Alternate Authentication Material: Web Session Cookie"}],
        dedupe_key=f"SESS-002:{event['session_ref']}",
    )


@rule
def sess_003_replay(event):
    """A token that should no longer work being presented anyway."""
    if event["event_type"] != "session.replay":
        return None
    return Alert(
        rule_id="SESS-003",
        rule_name="Expired or revoked session token replayed",
        category="Credential Access",
        severity="high",
        actor=event["actor"],
        src_ip=event["src_ip"],
        summary=(
            f"A token that was {_detail(event, 'state', 'no longer valid')} was presented from "
            f"{event['src_ip']}. The holder retained material they should not have."
        ),
        evidence=[event["seq"]],
        mitre=[{"id": "T1539", "name": "Steal Web Session Cookie"}],
        dedupe_key=f"SESS-003:{event['src_ip']}",
    )


@rule
def sess_004_concurrent_origins(event):
    """One account live from two places at once."""
    if event["event_type"] != "session.created":
        return None
    user = event["actor"]

    rows = query(
        """SELECT seq, src_ip FROM audit_log
           WHERE event_type = 'session.created' AND actor = ? AND ts >= ? AND seq <= ?
           ORDER BY seq""",
        (user, shift(event["ts"], THRESHOLDS["concurrent_window"]), event["seq"]),
    )
    origins = {r["src_ip"] for r in rows if r["src_ip"]}
    if len(origins) < 2:
        return None

    return Alert(
        rule_id="SESS-004",
        rule_name="Concurrent sessions from separate origins",
        category="Credential Access",
        severity="medium",
        actor=user,
        src_ip=event["src_ip"],
        summary=(
            f"'{user}' opened sessions from {len(origins)} origins "
            f"({', '.join(sorted(origins))}) within "
            f"{THRESHOLDS['concurrent_window'] // 60} minutes."
        ),
        evidence=[r["seq"] for r in rows],
        mitre=[{"id": "T1078", "name": "Valid Accounts"}],
        dedupe_key=f"SESS-004:{user}",
    )


# --- privilege boundary rules ------------------------------------------------

@rule
def priv_001_forced_browsing(event):
    """A signed-in user reaching for a route their role does not cover."""
    if event["event_type"] != "access.denied":
        return None
    if event["actor"] == "anonymous":
        return None

    return Alert(
        rule_id="PRIV-001",
        rule_name="Authenticated user refused at an administrative route",
        category="Privilege Escalation",
        severity="high",
        actor=event["actor"],
        src_ip=event["src_ip"],
        summary=(
            f"'{event['actor']}' (role: {event['actor_role']}) requested {event['path']}, "
            f"which requires role '{_detail(event, 'required_role', 'admin')}'. "
            "Request was refused."
        ),
        evidence=[event["seq"]],
        mitre=[{"id": "T1548", "name": "Abuse Elevation Control Mechanism"}],
        dedupe_key=f"PRIV-001:{event['actor']}:{event['path']}",
    )


@rule
def priv_002_admin_surface_enumeration(event):
    """Several distinct restricted routes tried in quick succession — the
    difference between a misclick and a deliberate sweep."""
    if event["event_type"] not in ("access.denied", "recon.sensitive_path"):
        return None
    actor = event["actor"]
    key = actor if actor != "anonymous" else event["src_ip"]
    if not key:
        return None

    column = "actor" if actor != "anonymous" else "src_ip"
    rows = query(
        f"""SELECT seq, path FROM audit_log
            WHERE event_type IN ('access.denied', 'recon.sensitive_path')
              AND {column} = ? AND ts >= ? AND seq <= ?
            ORDER BY seq""",
        (key, shift(event["ts"], THRESHOLDS["forced_window"]), event["seq"]),
    )
    paths = {r["path"] for r in rows if r["path"]}
    if len(paths) < THRESHOLDS["forced_paths"]:
        return None

    return Alert(
        rule_id="PRIV-002",
        rule_name="Systematic probing of restricted routes",
        category="Privilege Escalation",
        severity="critical",
        actor=actor,
        src_ip=event["src_ip"],
        summary=(
            f"{key} probed {len(paths)} distinct restricted paths "
            f"({', '.join(sorted(paths)[:6])}) in "
            f"{THRESHOLDS['forced_window'] // 60} minutes. The spread indicates deliberate enumeration, "
            "not accidental navigation."
        ),
        evidence=[r["seq"] for r in rows],
        mitre=[
            {"id": "T1595.003", "name": "Active Scanning: Wordlist Scanning"},
            {"id": "T1548", "name": "Abuse Elevation Control Mechanism"},
        ],
        dedupe_key=f"PRIV-002:{key}",
    )


@rule
def priv_003_unauthenticated_probe(event):
    """Requests for restricted routes with no session at all.

    Deliberately anonymous-only. Internet-facing services are scanned
    constantly, so this is low-severity background noise. The same path probed
    by a signed-in account is a different matter entirely and is picked up by
    PRIV-002, which is why this rule steps aside when an actor is known.
    """
    if event["event_type"] != "recon.sensitive_path":
        return None
    if event["actor"] != "anonymous":
        return None
    return Alert(
        rule_id="PRIV-003",
        rule_name="Unauthenticated request for a restricted path",
        category="Reconnaissance",
        severity="low",
        actor=event["actor"],
        src_ip=event["src_ip"],
        summary=f"{event['src_ip']} requested {event['path']} without a session.",
        evidence=[event["seq"]],
        mitre=[{"id": "T1595.003", "name": "Active Scanning: Wordlist Scanning"}],
        dedupe_key=f"PRIV-003:{event['src_ip']}:{event['path']}",
        cooldown=300,
    )


# --- engine ------------------------------------------------------------------

def _suppressed(alert: Alert, at_ts: str) -> bool:
    """Collapse repeats of the same finding inside its cooldown window."""
    if not alert.dedupe_key:
        return False
    recent = query(
        "SELECT id FROM alerts WHERE dedupe_key = ? AND ts >= ? AND ts <= ? LIMIT 1",
        (alert.dedupe_key, shift(at_ts, alert.cooldown), at_ts),
        one=True,
    )
    return recent is not None


def evaluate(event) -> list:
    """Run every rule against one freshly written audit entry."""
    raised = []
    for check in RULES:
        try:
            alert = check(event)
        except Exception:  # a broken rule must never break the sensor path
            continue
        if alert is None or _suppressed(alert, event["ts"]):
            continue

        alert_id = execute(
            """INSERT INTO alerts
               (ts, rule_id, rule_name, category, severity, actor, src_ip,
                summary, evidence, mitre, dedupe_key)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                event["ts"],
                alert.rule_id,
                alert.rule_name,
                alert.category,
                alert.severity,
                alert.actor,
                alert.src_ip,
                alert.summary,
                json.dumps(sorted(set(alert.evidence))),
                json.dumps(alert.mitre),
                alert.dedupe_key,
            ),
        )

        from incidents import correlate

        correlate(alert_id)
        raised.append(alert_id)

    return raised
