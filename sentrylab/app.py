"""SentryLab — a small application with a full detection and forensics pipeline behind it.

Two roles exist: a standard user and an administrator. Every authorization
decision, successful or refused, is written to a hash-chained audit log. Rules
run over that log, alerts correlate into incidents, and incidents render as
forensic reports that cite the raw entries behind every claim.

Run it:  python app.py
"""

import json
import os
import re
import secrets
import hmac
from pathlib import Path
from urllib.parse import urlsplit

from flask import (
    Flask, Response, abort, flash, g, redirect, render_template, request,
    session, url_for,
)

import db as database
import simulator
from audit import chain_status_for_rows, head_hash, record, source_label, tamper_with_entry, verify_chain
from auth import (
    COOKIE_NAME, attempt_login, client_ip, create_session, load_session,
    login_required, require_role, revoke_session, user_agent,
)
from db import execute, now, query
from detect import RULES, THRESHOLDS
from forensics import build_report, to_markdown
from incidents import (
    list_incident_evidence_sources, list_incidents, save_notes, set_status, stats,
)

# Paths that do not exist but are worth logging a request for. Scanners walk
# this kind of list; a legitimate user never types one.
SENSITIVE_PATTERNS = re.compile(
    r"(^/admin)|(\.env$)|(^/\.git)|(wp-admin)|(wp-login)|(phpmyadmin)"
    r"|(\.sql$)|(\.bak$)|(backup)|(^/config)|(\.php$)|(^/api/admin)|(shell)|(console)",
    re.IGNORECASE,
)


def _env_flag(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _csrf_token() -> str:
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def _safe_local_destination(value: str | None, fallback: str) -> str:
    """Return a same-origin absolute path, never an external redirect."""
    if not value or "\\" in value:
        return fallback
    parsed = urlsplit(value)
    if parsed.scheme or parsed.netloc or not parsed.path.startswith("/"):
        return fallback
    return value


def create_app(database_path: str | None = None) -> Flask:
    app = Flask(__name__, instance_relative_config=True)
    if not database_path:
        Path(app.instance_path).mkdir(parents=True, exist_ok=True)

    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SENTRYLAB_SECRET", secrets.token_hex(32)),
        DATABASE=database_path or str(Path(app.instance_path) / "sentrylab.db"),
        # Lab setting. Lets you present different source addresses from one
        # machine via X-Forwarded-For so the session rules can be exercised.
        # Must be False in any real deployment not sitting behind a trusted proxy.
        TRUST_FORWARDED_FOR=_env_flag("SENTRYLAB_TRUST_FORWARDED_FOR"),
        # Response policy: kill a session the moment its origin changes. Off by
        # default so the demo can show what happens next; flip it to see the
        # detection double as a control.
        REVOKE_ON_ORIGIN_CHANGE=False,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=_env_flag("SENTRYLAB_SECURE_COOKIES"),
    )
    database.register(app)
    app.add_template_filter(source_label)

    @app.before_request
    def _before():
        load_session()
        if request.method == "POST":
            submitted = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
            expected = session.get("_csrf_token")
            if not submitted or not expected or not hmac.compare_digest(submitted, expected):
                abort(400, description="Invalid or missing CSRF token.")

    @app.after_request
    def _security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; base-uri 'self'; object-src 'none'; "
            "frame-ancestors 'none'; form-action 'self'; img-src 'self' data:; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com",
        )
        if request.is_secure:
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        return response

    @app.context_processor
    def _context():
        return {"current_user": g.get("user"), "now": now(), "csrf_token": _csrf_token()}

    register_routes(app)
    return app


def register_routes(app: Flask) -> None:

    # --- public ---------------------------------------------------------------

    @app.route("/")
    def index():
        if g.get("user"):
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/login", methods=("GET", "POST"))
    def login():
        if request.method == "POST":
            username = (request.form.get("username") or "").strip()
            password = request.form.get("password") or ""
            user, error = attempt_login(username, password)

            if error:
                flash(error, "error")
                return render_template("login.html", username=username), 401

            token = create_session(user)
            destination = _safe_local_destination(
                request.args.get("next"), url_for("dashboard")
            )

            response = redirect(destination)
            response.set_cookie(
                COOKIE_NAME, token, httponly=True, samesite="Lax", path="/",
                secure=request.is_secure or app.config["SESSION_COOKIE_SECURE"],
            )
            return response

        return render_template("login.html", username="")

    @app.route("/logout", methods=("POST",))
    def logout():
        user = g.get("user")
        if user:
            revoke_session(user["ref"], "signed out")
            record("auth.logout", "success", actor=user["username"],
                   actor_role=user["role"], session_ref=user["ref"],
                   src_ip=client_ip(), user_agent=user_agent(),
                   method=request.method, path=request.path)
        response = redirect(url_for("login"))
        response.delete_cookie(COOKIE_NAME, path="/")
        return response

    # --- standard user area ---------------------------------------------------

    @app.route("/dashboard")
    @login_required
    def dashboard():
        user = g.user
        mine = query(
            """SELECT seq, ts, event_type, outcome, path FROM audit_log
               WHERE actor = ? AND source = 'live'
               ORDER BY seq DESC LIMIT 12""",
            (user["username"],),
        )
        return render_template("dashboard.html", recent=mine)

    @app.route("/profile")
    @login_required
    def profile():
        sessions = query(
            """SELECT ref, created_at, last_seen_at, bound_ip, revoked
               FROM sessions WHERE user_id = ? ORDER BY id DESC LIMIT 8""",
            (g.user["user_id"],),
        )
        return render_template("profile.html", sessions=sessions)

    # --- administrator area ---------------------------------------------------

    @app.route("/admin")
    @require_role("admin")
    def admin_home():
        return render_template("admin_home.html", summary=stats())

    @app.route("/admin/users")
    @require_role("admin")
    def admin_users():
        users = query("SELECT * FROM users ORDER BY id")
        return render_template("admin_users.html", users=users)

    @app.route("/admin/settings")
    @require_role("admin")
    def admin_settings():
        return render_template(
            "admin_settings.html",
            thresholds=THRESHOLDS,
            rule_count=len(RULES),
            trust_xff=app.config["TRUST_FORWARDED_FOR"],
            revoke_on_origin=app.config["REVOKE_ON_ORIGIN_CHANGE"],
        )

    @app.route("/admin/users/<int:user_id>/unlock", methods=("POST",))
    @require_role("admin")
    def admin_unlock(user_id: int):
        target = query("SELECT username FROM users WHERE id = ?", (user_id,), one=True)
        execute("UPDATE users SET failed_streak = 0, locked_until = NULL WHERE id = ?", (user_id,))
        record("admin.account_unlocked", "success", actor=g.user["username"],
               actor_role=g.user["role"], session_ref=g.user["ref"],
               src_ip=client_ip(), user_agent=user_agent(),
               method=request.method, path=request.path,
               details={"target": target["username"] if target else user_id})
        flash(f"Unlocked {target['username'] if target else user_id}.", "ok")
        return redirect(url_for("admin_users"))

    # --- SOC console ----------------------------------------------------------

    @app.route("/soc")
    @require_role("admin")
    def soc_home():
        return render_template(
            "soc_home.html",
            summary=stats(),
            recent_alerts=query("SELECT * FROM alerts ORDER BY id DESC LIMIT 8"),
            open_incidents=list_incidents("open")[:6],
            head=head_hash(),
            by_severity=query(
                """SELECT severity, COUNT(*) AS c FROM alerts
                   GROUP BY severity ORDER BY c DESC"""
            ),
        )

    @app.route("/soc/logs")
    @require_role("admin")
    def soc_logs():
        filters, params = [], []
        actor = request.args.get("actor", "").strip()
        event_type = request.args.get("event_type", "").strip()
        outcome = request.args.get("outcome", "").strip()
        source = request.args.get("source", "").strip()
        search = request.args.get("q", "").strip()

        if actor:
            filters.append("actor = ?"); params.append(actor)
        if event_type:
            filters.append("event_type = ?"); params.append(event_type)
        if outcome:
            filters.append("outcome = ?"); params.append(outcome)
        if source:
            filters.append("source = ?"); params.append(source)
        if search:
            filters.append("(path LIKE ? OR src_ip LIKE ? OR details LIKE ?)")
            params += [f"%{search}%"] * 3

        where = f"WHERE {' AND '.join(filters)}" if filters else ""
        rows = query(f"SELECT * FROM audit_log {where} ORDER BY seq DESC LIMIT 300", tuple(params))

        return render_template(
            "soc_logs.html",
            rows=rows,
            chain=chain_status_for_rows(rows),
            event_types=[r["event_type"] for r in query(
                "SELECT DISTINCT event_type FROM audit_log ORDER BY event_type")],
            actors=[r["actor"] for r in query(
                "SELECT DISTINCT actor FROM audit_log ORDER BY actor")],
            selected={"actor": actor, "event_type": event_type, "outcome": outcome,
                      "source": source, "q": search},
            total=query("SELECT COUNT(*) AS c FROM audit_log", one=True)["c"],
        )

    @app.route("/soc/alerts")
    @require_role("admin")
    def soc_alerts():
        rows = query(
            """SELECT a.*, (
                   SELECT GROUP_CONCAT(DISTINCT e.source)
                   FROM json_each(a.evidence) citation
                   JOIN audit_log e ON e.seq = citation.value
               ) AS evidence_sources
               FROM alerts a ORDER BY a.id DESC LIMIT 200"""
        )
        return render_template("soc_alerts.html", alerts=rows,
                               parse=lambda s: json.loads(s or "[]"))

    @app.route("/soc/incidents")
    @require_role("admin")
    def soc_incidents():
        status = request.args.get("status") or None
        return render_template(
            "soc_incidents.html", incidents=list_incidents(status), status=status,
            evidence_sources=list_incident_evidence_sources(status),
        )

    @app.route("/soc/incidents/<int:incident_id>")
    @require_role("admin")
    def soc_incident(incident_id: int):
        report = build_report(incident_id)
        if report is None:
            return render_template("denied.html", required_role="admin",
                                   message="No incident with that number."), 404
        return render_template("soc_incident.html", report=report)

    @app.route("/soc/incidents/<int:incident_id>/status", methods=("POST",))
    @require_role("admin")
    def soc_incident_status(incident_id: int):
        status = request.form.get("status", "open")
        if status in ("open", "contained", "closed"):
            set_status(incident_id, status)
            record("incident.status_changed", "success", actor=g.user["username"],
                   actor_role=g.user["role"], session_ref=g.user["ref"],
                   src_ip=client_ip(), user_agent=user_agent(),
                   method=request.method, path=request.path,
                   details={"incident": incident_id, "status": status},
                   run_detection=False)
            flash(f"Incident IR-{incident_id:04d} marked {status}.", "ok")
        return redirect(url_for("soc_incident", incident_id=incident_id))

    @app.route("/soc/incidents/<int:incident_id>/notes", methods=("POST",))
    @require_role("admin")
    def soc_incident_notes(incident_id: int):
        save_notes(incident_id, request.form.get("notes", "").strip())
        flash("Notes saved.", "ok")
        return redirect(url_for("soc_incident", incident_id=incident_id))

    @app.route("/soc/incidents/<int:incident_id>/report.md")
    @require_role("admin")
    def soc_report_markdown(incident_id: int):
        report = build_report(incident_id)
        if report is None:
            return "Not found", 404
        return Response(
            to_markdown(report),
            mimetype="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="{report["report_id"]}.md"'},
        )

    @app.route("/soc/incidents/<int:incident_id>/report.json")
    @require_role("admin")
    def soc_report_json(incident_id: int):
        report = build_report(incident_id)
        if report is None:
            return "Not found", 404
        return Response(
            json.dumps(report, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": f'attachment; filename="{report["report_id"]}.json"'},
        )

    @app.route("/soc/integrity", methods=("GET", "POST"))
    @require_role("admin")
    def soc_integrity():
        result = None
        if request.method == "POST":
            action = request.form.get("action")
            if action == "verify":
                result = verify_chain()
            elif action == "tamper":
                target = request.form.get("seq", type=int)
                if target and tamper_with_entry(target):
                    flash(f"Entry #{target} was edited directly in the database, "
                          "without updating its digest. Verify the chain now.", "warn")
                else:
                    flash("No entry with that sequence number.", "error")
                return redirect(url_for("soc_integrity"))

        return render_template(
            "soc_integrity.html",
            result=result or verify_chain(),
            sample=query("SELECT seq, ts, event_type, actor FROM audit_log "
                         "ORDER BY seq DESC LIMIT 15"),
        )

    @app.route("/soc/simulator", methods=("GET", "POST"))
    @require_role("admin")
    def soc_simulator():
        if request.method == "POST":
            key = request.form.get("scenario", "")
            try:
                outcome = simulator.run(key)
            except KeyError:
                flash("Unknown scenario.", "error")
                return redirect(url_for("soc_simulator"))
            flash(
                f"{outcome['name']}: {outcome['events']} events written, "
                f"{outcome['alerts']} alert(s) raised.",
                "ok",
            )
            return redirect(url_for("soc_incidents"))

        return render_template("soc_simulator.html", scenarios=simulator.SCENARIOS)

    # --- error handling -------------------------------------------------------

    @app.errorhandler(404)
    def not_found(_error):
        path = request.path
        if SENSITIVE_PATTERNS.search(path):
            user = g.get("user")
            record(
                "recon.sensitive_path",
                "blocked",
                actor=user["username"] if user else "anonymous",
                actor_role=user["role"] if user else None,
                session_ref=user["ref"] if user else None,
                src_ip=client_ip(),
                user_agent=user_agent(),
                method=request.method,
                path=path,
                details={"reason": "no_such_route", "matched": "sensitive path pattern"},
            )
        return render_template("notfound.html", path=path), 404


def bootstrap(app: Flask) -> None:
    """Create the schema and the two accounts if this is a fresh database."""
    from seed import seed_users

    with app.app_context():
        database.init_db()
        seed_users()


if __name__ == "__main__":
    application = create_app()
    bootstrap(application)
    port = int(os.environ.get("SENTRYLAB_PORT", "5050"))
    print(f"\n  SentryLab → http://127.0.0.1:{port}")
    print("  admin / Admin#Lab2024   ·   jdoe / Analyst#Lab2024\n")
    application.run(host="127.0.0.1", port=port, debug=False)
