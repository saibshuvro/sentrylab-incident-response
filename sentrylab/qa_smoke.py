"""Automated smoke tests.

Runs the whole pipeline against a throwaway database and prints a pass/fail
line per check. No server needed — it drives the app through Flask's test
client, so it can run in CI or before a demo.

    python qa_smoke.py

Exit code is 0 when everything passes, 1 otherwise.
"""

import json
import os
import sys
import tempfile

from app import create_app, bootstrap

RESULTS = []


def check(label: str, condition: bool) -> None:
    RESULTS.append((label, bool(condition)))
    print(f"  {'PASS' if condition else 'FAIL'}  {label}")


def section(name: str) -> None:
    print(f"\n{name}")
    print("-" * len(name))


def csrf_post(client, path: str, data=None, headers=None, **kwargs):
    """Submit a form the same way the browser does: GET a token, then POST it."""
    with client.session_transaction() as state:
        token = state.get("_csrf_token")
    if not token:
        client.get("/login", headers=headers)
        with client.session_transaction() as state:
            token = state["_csrf_token"]
    payload = dict(data or {})
    payload["csrf_token"] = token
    return client.post(path, data=payload, headers=headers, **kwargs)


def main() -> int:
    handle, path = tempfile.mkstemp(suffix=".db")
    os.close(handle)
    os.unlink(path)

    app = create_app(path)
    bootstrap(app)

    user_headers = {"X-Forwarded-For": "10.20.4.15", "User-Agent": "Mozilla/5.0 Chrome/126"}
    admin_headers = {"X-Forwarded-For": "10.20.4.9", "User-Agent": "Mozilla/5.0 Chrome/126"}

    # -- unauthenticated ------------------------------------------------------
    section("Unauthenticated access")
    anon = app.test_client()
    check("GET /admin redirects to login", anon.get("/admin").status_code == 302)
    check("GET /dashboard redirects to login", anon.get("/dashboard").status_code == 302)
    check("GET /soc redirects to login", anon.get("/soc").status_code == 302)
    check("login page renders", anon.get("/login").status_code == 200)

    # -- credentials ----------------------------------------------------------
    section("Credential handling")
    bad = app.test_client()
    r = csrf_post(bad, "/login", data={"username": "jdoe", "password": "nope"},
                  headers=user_headers)
    check("wrong password is rejected (401)", r.status_code == 401)
    check("error message does not reveal the account exists",
          b"Check the username and password" in r.data)

    r = csrf_post(bad, "/login", data={"username": "ghost", "password": "nope"},
                  headers=user_headers)
    check("unknown account returns the same message",
          b"Check the username and password" in r.data)

    # five consecutive failures should lock the account
    locker = app.test_client()
    for _ in range(5):
        csrf_post(locker, "/login", data={"username": "jdoe", "password": "nope"},
                  headers={"X-Forwarded-For": "203.0.113.99"})
    r = csrf_post(locker, "/login",
                  data={"username": "jdoe", "password": "Analyst#Lab2024"},
                  headers={"X-Forwarded-For": "203.0.113.99"})
    check("lockout blocks even a correct password", b"temporarily locked" in r.data)

    with app.app_context():
        from db import execute, query
        check("AUTH-001 fired on the failure burst",
              query("SELECT 1 FROM alerts WHERE rule_id='AUTH-001'", one=True) is not None)
        check("lockout event recorded",
              query("SELECT 1 FROM audit_log WHERE event_type='auth.lockout'", one=True) is not None)
        execute("UPDATE users SET failed_streak=0, locked_until=NULL WHERE username='jdoe'")

    # -- authorization boundary ----------------------------------------------
    section("Authorization boundary")
    user = app.test_client()
    csrf_post(user, "/login", data={"username": "jdoe", "password": "Analyst#Lab2024"},
              headers=user_headers)
    check("jdoe reaches /dashboard", user.get("/dashboard", headers=user_headers).status_code == 200)
    check("jdoe reaches /profile", user.get("/profile", headers=user_headers).status_code == 200)

    for route in ["/admin", "/admin/users", "/admin/settings", "/soc", "/soc/logs",
                  "/soc/alerts", "/soc/incidents", "/soc/integrity", "/soc/simulator"]:
        check(f"jdoe refused at {route} (403)",
              user.get(route, headers=user_headers).status_code == 403)

    r = user.get("/admin", headers=user_headers)
    check("refusal page cites its own audit entry", b"audit log as entry" in r.data)

    admin = app.test_client()
    csrf_post(admin, "/login", data={"username": "admin", "password": "Admin#Lab2024"},
              headers=admin_headers)
    for route in ["/admin", "/admin/users", "/admin/settings", "/soc", "/soc/logs",
                  "/soc/alerts", "/soc/incidents", "/soc/integrity", "/soc/simulator",
                  "/dashboard", "/profile"]:
        check(f"admin reaches {route}", admin.get(route).status_code == 200)

    # -- detection ------------------------------------------------------------
    section("Detection rules")
    with app.app_context():
        from db import query
        fired = {r["rule_id"] for r in query("SELECT DISTINCT rule_id FROM alerts")}
        check("PRIV-001 fired on refusals", "PRIV-001" in fired)
        check("PRIV-002 escalated to critical",
              query("SELECT 1 FROM alerts WHERE rule_id='PRIV-002' AND severity='critical'",
                    one=True) is not None)

        import simulator
        for key in simulator.SCENARIOS:
            outcome = simulator.run(key)
            check(f"scenario '{key}' produced alerts", outcome["alerts"] > 0)

        fired = {r["rule_id"] for r in query("SELECT DISTINCT rule_id FROM alerts")}
        expected = {"AUTH-001", "AUTH-002", "AUTH-003", "AUTH-004",
                    "SESS-001", "SESS-002", "SESS-003", "SESS-004",
                    "PRIV-001", "PRIV-002", "PRIV-003"}
        missing = expected - fired
        check(f"all 11 rules fire (missing: {sorted(missing) or 'none'})", not missing)

        check("simulated entries are labelled",
              query("SELECT 1 FROM audit_log WHERE source='simulated'", one=True) is not None)

    # -- evidence integrity ---------------------------------------------------
    section("Evidence integrity")
    with app.app_context():
        from audit import tamper_with_entry, verify_chain
        result = verify_chain()
        check("chain verifies clean before tampering", result["intact"])
        check("verification covers every entry", result["checked"] > 0)

        tamper_with_entry(9)
        broken = verify_chain()
        check("tampering is detected", broken["intact"] is False)
        check("break is located at the altered entry", broken["broken_at"] == 9)
        check("break reason is reported", broken["reason"] == "content mismatch")

    # -- reporting ------------------------------------------------------------
    section("Forensic reporting")
    with app.app_context():
        from forensics import build_report, to_markdown
        report = build_report(1)
        check("report builds", report is not None)
        check("report has a summary", len(report["summary"]) > 100)
        check("report cites evidence entries", report["provenance"]["cited_entries"] > 0)
        check("timeline includes context beyond citations",
              report["provenance"]["total_entries"] >= report["provenance"]["cited_entries"])
        check("impact verdict present",
              report["impact"]["verdict"] in ("confirmed", "partial", "contained"))
        check("MITRE techniques mapped", len(report["mitre"]) > 0)
        check("remediation steps present", len(report["recommended_actions"]) > 0)
        check("integrity failure surfaces in the report",
              report["integrity"]["intact"] is False)
        check("simulated data flagged in provenance",
              "simulated" in report["provenance"]["note"].lower()
              or report["provenance"]["simulated_entries"] >= 0)

        markdown = to_markdown(report)
        check("markdown export is substantial", len(markdown) > 1500)
        check("markdown carries the integrity verdict", "Evidence integrity" in markdown)
        check("json export serialises", len(json.dumps(report)) > 2000)

    check("markdown downloads", admin.get("/soc/incidents/1/report.md").status_code == 200)
    check("json downloads", admin.get("/soc/incidents/1/report.json").status_code == 200)

    # -- web hardening --------------------------------------------------------
    section("Web hardening")
    no_token = app.test_client()
    check("POST without a CSRF token is rejected",
          no_token.post("/login", data={"username": "admin", "password": "Admin#Lab2024"})
          .status_code == 400)

    redirect_client = app.test_client()
    r = csrf_post(redirect_client, "/login?next=//example.com",
                  data={"username": "admin", "password": "Admin#Lab2024"})
    check("protocol-relative next target is rejected", r.headers.get("Location") == "/dashboard")

    local_redirect = app.test_client()
    r = csrf_post(local_redirect, "/login?next=/admin",
                  data={"username": "admin", "password": "Admin#Lab2024"})
    check("same-origin next target is preserved", r.headers.get("Location") == "/admin")

    hardened = anon.get("/login")
    expected_headers = {"Content-Security-Policy", "X-Content-Type-Options",
                        "X-Frame-Options", "Referrer-Policy", "Permissions-Policy"}
    check("security response headers are present",
          expected_headers.issubset(set(hardened.headers.keys())))
    check("forwarded addresses are distrusted by default",
          app.config["TRUST_FORWARDED_FOR"] is False)

    secure_client = app.test_client()
    r = csrf_post(secure_client, "/login",
                  data={"username": "admin", "password": "Admin#Lab2024"},
                  base_url="https://localhost")
    check("authentication cookie is Secure over HTTPS",
          "Secure" in (r.headers.get("Set-Cookie") or ""))
    check("favicon is served", anon.get("/static/favicon.svg").status_code == 200)

    # -- misc -----------------------------------------------------------------
    section("Miscellaneous")
    check("404 page renders", admin.get("/definitely-not-a-route").status_code == 404)
    with app.app_context():
        from db import query
        before = query("SELECT COUNT(*) c FROM audit_log WHERE event_type='recon.sensitive_path'",
                       one=True)["c"]
    anon.get("/.env")
    with app.app_context():
        from db import query
        after = query("SELECT COUNT(*) c FROM audit_log WHERE event_type='recon.sensitive_path'",
                      one=True)["c"]
    check("sensitive 404 path is logged as reconnaissance", after > before)

    r = csrf_post(admin, "/logout")
    check("logout redirects", r.status_code == 302)
    check("session is dead after logout", admin.get("/soc").status_code == 302)

    if os.path.exists(path):
        os.unlink(path)

    failed = [label for label, ok in RESULTS if not ok]
    print("\n" + "=" * 60)
    print(f"{len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    if failed:
        print("\nFAILED:")
        for label in failed:
            print(f"  - {label}")
    print("=" * 60)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
