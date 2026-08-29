"""Scenario generator.

Writes realistic telemetry into the same audit log the live application uses,
so the detection rules, correlation, and reporting all run against it
unmodified. Nothing here exploits anything: it produces the *records* an
attack would leave, which is what the detection side needs in order to be
exercised and tuned.

Every generated entry is stamped source='simulated' and stays labelled that
way through alerts, incidents, and the final report, so exercise data can never
be mistaken for a record of real user activity.

Timestamps run from `span` seconds ago up to the present, and entries are
written in chronological order so sequence order matches time order. Because
the rules anchor their windows to each event's own timestamp, backdating works
exactly as live traffic would.
"""

from db import now, shift

# Origins used by scenarios. Documentation-range and RFC1918 addresses only.
HOSTILE_IP = "203.0.113.47"
SECOND_IP = "198.51.100.22"
OFFICE_IP = "10.20.4.15"

SCANNER_UA = "python-requests/2.31.0"
BROWSER_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36"
MOBILE_UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 Version/17.5 Mobile Safari/604.1"

ADMIN_PATHS = ["/admin", "/admin/users", "/admin/settings", "/admin/export", "/admin/console"]
SPRAY_ACCOUNTS = ["admin", "administrator", "root", "jdoe", "svc_backup", "test"]


class Timeline:
    """Emits events on a rising clock so ordering is always consistent."""

    def __init__(self, span_seconds: int):
        self.cursor = span_seconds
        self.count = 0

    def at(self, advance: float) -> str:
        self.cursor = max(0.0, self.cursor - advance)
        self.count += 1
        return shift(now(), self.cursor)


def _emit(clock, advance, event_type, outcome, **kwargs):
    from audit import record

    kwargs.setdefault("source", "simulated")
    return record(event_type, outcome, ts=clock.at(advance), **kwargs)


# --- scenarios ---------------------------------------------------------------

def credential_stuffing():
    """A burst of guesses against one account that eventually lands."""
    clock = Timeline(230)
    for i in range(7):
        _emit(clock, 8, "auth.login.failure", "failure",
              src_ip=HOSTILE_IP, user_agent=SCANNER_UA, method="POST", path="/login",
              details={"username": "jdoe", "reason": "bad_password", "consecutive_failures": i + 1})
    _emit(clock, 6, "auth.login.success", "success",
          actor="jdoe", actor_role="user",
          src_ip=HOSTILE_IP, user_agent=SCANNER_UA, method="POST", path="/login",
          details={"username": "jdoe"})
    _emit(clock, 2, "session.created", "success",
          actor="jdoe", actor_role="user", session_ref="S-sim0a1b",
          src_ip=HOSTILE_IP, user_agent=SCANNER_UA, method="POST", path="/login",
          details={"lifetime_seconds": 28800})
    return "Credential stuffing", clock.count


def password_spray():
    """One password tried thinly across many accounts to stay under lockout."""
    clock = Timeline(280)
    for account in SPRAY_ACCOUNTS:
        reason = "unknown_account" if account not in ("admin", "jdoe") else "bad_password"
        for _ in range(2):
            _emit(clock, 11, "auth.login.failure", "failure",
                  src_ip=SECOND_IP, user_agent=SCANNER_UA, method="POST", path="/login",
                  details={"username": account, "reason": reason})
    return "Password spray", clock.count


def session_hijack():
    """A live session appearing from somewhere it was never issued to."""
    clock = Timeline(200)
    ref = "S-sim7f2c"
    _emit(clock, 10, "session.created", "success",
          actor="jdoe", actor_role="user", session_ref=ref,
          src_ip=OFFICE_IP, user_agent=BROWSER_UA, method="POST", path="/login",
          details={"lifetime_seconds": 28800})
    _emit(clock, 20, "access.granted", "success",
          actor="jdoe", actor_role="user", session_ref=ref,
          src_ip=OFFICE_IP, user_agent=BROWSER_UA, method="GET", path="/dashboard",
          details={"required_role": "any"})
    _emit(clock, 25, "session.origin_change", "info",
          actor="jdoe", actor_role="user", session_ref=ref,
          src_ip=HOSTILE_IP, user_agent=MOBILE_UA, method="GET", path="/dashboard",
          details={"bound_ip": OFFICE_IP, "observed_ip": HOSTILE_IP})
    _emit(clock, 2, "session.fingerprint_change", "info",
          actor="jdoe", actor_role="user", session_ref=ref,
          src_ip=HOSTILE_IP, user_agent=MOBILE_UA, method="GET", path="/dashboard",
          details={"bound_ua": BROWSER_UA, "observed_ua": MOBILE_UA})
    _emit(clock, 30, "session.replay", "blocked",
          actor="jdoe", actor_role="user", session_ref=ref,
          src_ip=HOSTILE_IP, user_agent=MOBILE_UA, method="GET", path="/admin",
          details={"state": "revoked", "reason": "analyst revoked during triage"})
    return "Session hijack", clock.count


def admin_sweep():
    """A standard account walking the administrative surface."""
    clock = Timeline(190)
    ref = "S-sim3d9e"
    for path in ADMIN_PATHS:
        _emit(clock, 14, "access.denied", "blocked",
              actor="jdoe", actor_role="user", session_ref=ref,
              src_ip=OFFICE_IP, user_agent=BROWSER_UA, method="GET", path=path,
              details={"required_role": "admin", "actual_role": "user",
                       "reason": "insufficient_role"})
    for path in ["/admin/backup.sql", "/.env", "/admin.php"]:
        _emit(clock, 9, "recon.sensitive_path", "blocked",
              actor="jdoe", actor_role="user", session_ref=ref,
              src_ip=OFFICE_IP, user_agent=BROWSER_UA, method="GET", path=path,
              details={"reason": "no_such_route", "matched": "sensitive path pattern"})
    return "Administrative surface sweep", clock.count


def full_chain():
    """Reconnaissance through to attempted escalation, as one continuous story."""
    clock = Timeline(290)
    ref = "S-simc4a7"

    for path in ["/.env", "/admin.php", "/backup.zip"]:
        _emit(clock, 6, "recon.sensitive_path", "blocked",
              src_ip=HOSTILE_IP, user_agent=SCANNER_UA, method="GET", path=path,
              details={"reason": "no_such_route", "matched": "sensitive path pattern"})

    for account in ["admin", "root", "svc_backup"]:
        _emit(clock, 7, "auth.login.failure", "failure",
              src_ip=HOSTILE_IP, user_agent=SCANNER_UA, method="POST", path="/login",
              details={"username": account,
                       "reason": "unknown_account" if account != "admin" else "bad_password"})

    for i in range(6):
        _emit(clock, 7, "auth.login.failure", "failure",
              src_ip=HOSTILE_IP, user_agent=SCANNER_UA, method="POST", path="/login",
              details={"username": "jdoe", "reason": "bad_password",
                       "consecutive_failures": i + 1})

    _emit(clock, 8, "auth.login.success", "success",
          actor="jdoe", actor_role="user",
          src_ip=HOSTILE_IP, user_agent=BROWSER_UA, method="POST", path="/login",
          details={"username": "jdoe"})
    _emit(clock, 2, "session.created", "success",
          actor="jdoe", actor_role="user", session_ref=ref,
          src_ip=HOSTILE_IP, user_agent=BROWSER_UA, method="POST", path="/login",
          details={"lifetime_seconds": 28800})
    _emit(clock, 5, "access.granted", "success",
          actor="jdoe", actor_role="user", session_ref=ref,
          src_ip=HOSTILE_IP, user_agent=BROWSER_UA, method="GET", path="/dashboard",
          details={"required_role": "any"})

    for path in ADMIN_PATHS[:4]:
        _emit(clock, 9, "access.denied", "blocked",
              actor="jdoe", actor_role="user", session_ref=ref,
              src_ip=HOSTILE_IP, user_agent=BROWSER_UA, method="GET", path=path,
              details={"required_role": "admin", "actual_role": "user",
                       "reason": "insufficient_role"})

    _emit(clock, 6, "session.origin_change", "info",
          actor="jdoe", actor_role="user", session_ref=ref,
          src_ip=SECOND_IP, user_agent=BROWSER_UA, method="GET", path="/admin/users",
          details={"bound_ip": HOSTILE_IP, "observed_ip": SECOND_IP})

    return "Full intrusion chain", clock.count


SCENARIOS = {
    "credential_stuffing": {
        "fn": credential_stuffing,
        "name": "Credential stuffing",
        "blurb": "Seven guesses against one account, then a success. Should raise AUTH-001 and AUTH-003.",
        "expects": ["AUTH-001", "AUTH-003"],
    },
    "password_spray": {
        "fn": password_spray,
        "name": "Password spray",
        "blurb": "Two attempts each across six accounts from one origin, staying under the lockout threshold. Should raise AUTH-002 and AUTH-004.",
        "expects": ["AUTH-002", "AUTH-004"],
    },
    "session_hijack": {
        "fn": session_hijack,
        "name": "Session hijack",
        "blurb": "A session issued in the office reappearing from an external address on a different client. Should raise SESS-001, SESS-002 and SESS-003.",
        "expects": ["SESS-001", "SESS-002", "SESS-003"],
    },
    "admin_sweep": {
        "fn": admin_sweep,
        "name": "Administrative surface sweep",
        "blurb": "A standard account requesting eight restricted paths in sequence. Should raise PRIV-001 and PRIV-002.",
        "expects": ["PRIV-001", "PRIV-002"],
    },
    "full_chain": {
        "fn": full_chain,
        "name": "Full intrusion chain",
        "blurb": "Scanning, spraying, a landed guess, then escalation attempts — correlated into one incident.",
        "expects": ["AUTH-001", "AUTH-002", "AUTH-003", "PRIV-001", "PRIV-002", "SESS-001"],
    },
}


def run(key: str) -> dict:
    scenario = SCENARIOS.get(key)
    if scenario is None:
        raise KeyError(key)

    from db import query

    before = query("SELECT COUNT(*) AS c FROM alerts", one=True)["c"]
    name, events = scenario["fn"]()
    after = query("SELECT COUNT(*) AS c FROM alerts", one=True)["c"]

    from audit import record

    record(
        "simulation.run",
        "info",
        actor="system",
        details={"scenario": key, "name": name, "events": events,
                 "alerts_raised": after - before},
        source="simulated",
        run_detection=False,
    )

    return {"name": name, "events": events, "alerts": after - before}
