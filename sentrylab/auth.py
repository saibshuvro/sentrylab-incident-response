"""Authentication, session handling, and authorization enforcement.

Sessions are server-side. The cookie carries a random 256-bit token; the
database stores only its SHA-256, so a leaked database dump does not hand an
attacker usable sessions. Each session records the origin address and client
string it was issued to, which is what makes the session anomaly rules in
detect.py possible at all.

This module is the sensor layer. It writes observations — "this session
presented from a different address" — and takes no view on whether that is an
attack. That judgement belongs to the rules.
"""

import functools
import hashlib
import secrets

from flask import current_app, g, redirect, request, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from audit import record
from db import execute, now, query, ts_offset

COOKIE_NAME = "sl_session"
SESSION_LIFETIME = 8 * 3600
LOCKOUT_THRESHOLD = 5
LOCKOUT_SECONDS = 300


def hash_password(password: str) -> str:
    return generate_password_hash(password)


def client_ip() -> str:
    """Resolve the caller's address.

    X-Forwarded-For is honoured only when TRUST_FORWARDED_FOR is set, which the
    lab enables so that different source addresses can be exercised from one
    machine. In a real deployment this must be false unless the app sits behind
    a proxy you control, otherwise any caller can forge their own origin.
    """
    if current_app.config.get("TRUST_FORWARDED_FOR"):
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


def user_agent() -> str:
    return request.headers.get("User-Agent", "")


def _sensor_context(**overrides) -> dict:
    base = {
        "src_ip": client_ip(),
        "user_agent": user_agent(),
        "method": request.method,
        "path": request.path,
    }
    base.update(overrides)
    return base


# --- session lifecycle -------------------------------------------------------

def create_session(user) -> str:
    token = secrets.token_urlsafe(32)
    ref = "S-" + secrets.token_hex(4)
    execute(
        """INSERT INTO sessions
           (ref, token_hash, user_id, created_at, last_seen_at, expires_at, bound_ip, bound_ua)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            ref,
            hashlib.sha256(token.encode()).hexdigest(),
            user["id"],
            now(),
            now(),
            ts_offset(-SESSION_LIFETIME),
            client_ip(),
            user_agent()[:400],
        ),
    )
    record(
        "session.created",
        "success",
        actor=user["username"],
        actor_role=user["role"],
        session_ref=ref,
        details={"lifetime_seconds": SESSION_LIFETIME},
        **_sensor_context(),
    )
    return token


def revoke_session(ref: str, reason: str) -> None:
    execute(
        "UPDATE sessions SET revoked = 1, revoked_reason = ? WHERE ref = ?",
        (reason, ref),
    )


def load_session() -> None:
    """Resolve the request's session and emit any integrity observations."""
    g.user = None
    g.session = None

    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return

    token_hash = hashlib.sha256(token.encode()).hexdigest()
    row = query(
        """SELECT s.*, u.username, u.role, u.display_name
           FROM sessions s JOIN users u ON u.id = s.user_id
           WHERE s.token_hash = ?""",
        (token_hash,),
        one=True,
    )

    if row is None:
        record(
            "session.replay",
            "blocked",
            details={"state": "unrecognised", "token_fingerprint": token_hash[:16]},
            **_sensor_context(),
        )
        return

    if row["revoked"]:
        record(
            "session.replay",
            "blocked",
            actor=row["username"],
            actor_role=row["role"],
            session_ref=row["ref"],
            details={"state": "revoked", "reason": row["revoked_reason"]},
            **_sensor_context(),
        )
        return

    if row["expires_at"] <= now():
        record(
            "session.replay",
            "blocked",
            actor=row["username"],
            actor_role=row["role"],
            session_ref=row["ref"],
            details={"state": "expired", "expired_at": row["expires_at"]},
            **_sensor_context(),
        )
        return

    observed_ip, observed_ua = client_ip(), user_agent()[:400]

    if observed_ip != row["bound_ip"]:
        record(
            "session.origin_change",
            "info",
            actor=row["username"],
            actor_role=row["role"],
            session_ref=row["ref"],
            details={"bound_ip": row["bound_ip"], "observed_ip": observed_ip},
            **_sensor_context(),
        )
        if current_app.config.get("REVOKE_ON_ORIGIN_CHANGE"):
            revoke_session(row["ref"], "origin changed mid-session")
            return

    if observed_ua != row["bound_ua"]:
        record(
            "session.fingerprint_change",
            "info",
            actor=row["username"],
            actor_role=row["role"],
            session_ref=row["ref"],
            details={"bound_ua": row["bound_ua"], "observed_ua": observed_ua},
            **_sensor_context(),
        )

    execute("UPDATE sessions SET last_seen_at = ? WHERE id = ?", (now(), row["id"]))
    g.user = row
    g.session = row


# --- credential verification -------------------------------------------------

def attempt_login(username: str, password: str):
    """Returns (user_row, failure_reason). Exactly one is non-None."""
    user = query("SELECT * FROM users WHERE username = ?", (username,), one=True)

    if user is None:
        record(
            "auth.login.failure",
            "failure",
            details={"username": username, "reason": "unknown_account"},
            **_sensor_context(),
        )
        return None, "Sign-in failed. Check the username and password."

    if user["locked_until"] and user["locked_until"] > now():
        record(
            "auth.login.failure",
            "blocked",
            actor=username,
            actor_role=user["role"],
            details={"username": username, "reason": "account_locked",
                     "locked_until": user["locked_until"]},
            **_sensor_context(),
        )
        return None, "This account is temporarily locked. Try again in a few minutes."

    if not check_password_hash(user["password_hash"], password):
        streak = user["failed_streak"] + 1
        locked_until = None
        if streak >= LOCKOUT_THRESHOLD:
            locked_until = ts_offset(-LOCKOUT_SECONDS)
        execute(
            "UPDATE users SET failed_streak = ?, locked_until = ? WHERE id = ?",
            (streak, locked_until, user["id"]),
        )
        record(
            "auth.login.failure",
            "failure",
            actor=username,
            actor_role=user["role"],
            details={"username": username, "reason": "bad_password", "consecutive_failures": streak},
            **_sensor_context(),
        )
        if locked_until:
            record(
                "auth.lockout",
                "info",
                actor=username,
                actor_role=user["role"],
                details={"threshold": LOCKOUT_THRESHOLD, "locked_until": locked_until,
                         "trigger": "consecutive failures"},
                **_sensor_context(),
            )
        return None, "Sign-in failed. Check the username and password."

    execute(
        "UPDATE users SET failed_streak = 0, locked_until = NULL WHERE id = ?",
        (user["id"],),
    )
    record(
        "auth.login.success",
        "success",
        actor=username,
        actor_role=user["role"],
        details={"username": username},
        **_sensor_context(),
    )
    return user, None


# --- authorization -----------------------------------------------------------

def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("user") is None:
            record("access.denied", "blocked",
                   details={"reason": "no_session", "required_role": "any"},
                   **_sensor_context())
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


def require_role(role: str):
    """Server-side authorization. The refusal is logged with everything an
    investigator needs to reconstruct who asked for what."""

    def decorator(view):
        @functools.wraps(view)
        def wrapped(*args, **kwargs):
            user = g.get("user")

            if user is None:
                record("recon.sensitive_path", "blocked",
                       details={"reason": "no_session", "required_role": role},
                       **_sensor_context())
                return redirect(url_for("login", next=request.path))

            if user["role"] != role:
                entry = record(
                    "access.denied",
                    "blocked",
                    actor=user["username"],
                    actor_role=user["role"],
                    session_ref=user["ref"],
                    details={"required_role": role, "actual_role": user["role"],
                             "reason": "insufficient_role"},
                    **_sensor_context(),
                )
                from flask import render_template

                # Showing the entry number is deliberate. A user who knows the
                # refusal was recorded, and can name the record, is far less
                # likely to keep probing — and an authorised tester gets a
                # reference to pivot on.
                return render_template(
                    "denied.html",
                    required_role=role,
                    entry_seq=entry["seq"],
                    entry_hash=entry["entry_hash"],
                ), 403

            record(
                "access.granted",
                "success",
                actor=user["username"],
                actor_role=user["role"],
                session_ref=user["ref"],
                details={"required_role": role},
                **_sensor_context(),
            )
            return view(*args, **kwargs)

        return wrapped

    return decorator
