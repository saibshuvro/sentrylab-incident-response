"""Automated smoke tests.

Runs the whole pipeline against a throwaway database and prints a pass/fail
line per check. No server needed — it drives the app through Flask's test
client, so it can run in CI or before a demo.

    python qa_smoke.py

Exit code is 0 when everything passes, 1 otherwise.
"""

import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from sqlite3 import IntegrityError
from tempfile import TemporaryDirectory
from threading import Barrier

from app import bootstrap, create_app
from audit import record, tamper_with_entry, verify_chain
from db import execute, query
from seed import ACCOUNTS
from simulator import SCENARIOS, run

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


def check_concurrent_appends(app):
    section("Concurrent audit appends")
    actor_batches = [tuple(f"qa-{worker}-{n}" for n in range(12)) for worker in range(8)]
    ready = Barrier(len(actor_batches))

    def append_batch(actors):
        with app.app_context():
            ready.wait(timeout=10)
            return [record("qa.concurrent", actor=actor, source="simulated", run_detection=False)["seq"]
                    for actor in actors]

    with app.app_context():
        initial = record("qa.initial", source="simulated", run_detection=False)["seq"]

    with ThreadPoolExecutor(max_workers=len(actor_batches)) as executor:
        results = list(executor.map(append_batch, actor_batches))

    expected = sorted(actor for batch in actor_batches for actor in batch)
    with app.app_context():
        rows = query("SELECT seq, actor FROM audit_log WHERE event_type = 'qa.concurrent' ORDER BY actor")
        check("all concurrent writes are stored exactly once and return their persisted sequences",
              [r["actor"] for r in rows] == expected
              and {r["seq"] for r in rows} == {seq for batch in results for seq in batch})
        result = verify_chain()
        check("the complete chain verifies after overlapping writes",
              result["intact"] and result["checked"] == len(expected) + 1)
        try:
            record("qa.invalid", outcome="invalid", run_detection=False)
        except IntegrityError:
            check("failed audit insert rolls back cleanly", verify_chain() == result)
        else:
            check("failed audit insert rolls back cleanly", False)
        record("qa.after_failure", run_detection=False)
        result = verify_chain()
        check("append succeeds after a rollback", result["intact"] and result["checked"] == len(expected) + 2)
        tamper_with_entry(initial)
        broken = verify_chain()
        check("verification locates the altered entry",
              not broken["intact"] and broken["broken_at"] == initial and broken["reason"] == "content mismatch")


def check_report_provenance(app):
    section("Forensic reporting and provenance")
    admin = app.test_client()
    user = app.test_client()
    seeds = {a["role"]: a for a in ACCOUNTS}
    check("admin can sign in to the scenario console",
          csrf_post(admin, "/login", data={k: seeds["admin"][k] for k in ("username", "password")}).status_code == 302)
    check("console can generate the administrative sweep",
          csrf_post(admin, "/soc/simulator", data={"scenario": "admin_sweep"}).status_code == 302)
    with app.app_context():
        case = query("SELECT id FROM incidents WHERE correlation_key = 'actor:jdoe'", one=True)
    check("the synthetic scenario created an account case", case is not None)
    if case is None:
        return

    case_path = f"/soc/incidents/{case['id']}"
    response = admin.get(case_path + "/report.json")
    report = response.get_json()
    check("JSON report downloads", response.status_code == 200 and report is not None)
    if report is None:
        return

    cited = {e["seq"] for e in report["timeline"] if e["cited"]}
    findings = {seq for d in report["detections"] for seq in d["evidence"]}
    provenance = report["provenance"]
    check("scenario finds the expected rules and cites exactly the matching evidence rows",
          {d["rule_id"] for d in report["detections"]} == {"PRIV-001", "PRIV-002"} and len(cited) == 5
          and cited == findings and all(e["source"] == "simulated" for e in report["timeline"]))
    check("synthetic case reports simulated evidence and uncited context",
          provenance["cited_sources"] == ["simulated"] and provenance["simulated_entries"] == 8
          and provenance["locally_observed_entries"] == 0 and provenance["cited_entries"] == len(cited))
    check("report has a summary, ATT&CK techniques, and recommendations",
          len(report["summary"]) > 100 and report["mitre"] and report["recommended_actions"])
    check("synthetic case records zero privileged grants and verifies clean",
          report["impact"]["privileged_access"] == 0 and report["integrity"]["intact"])
    markdown = admin.get(case_path + "/report.md")
    lines = markdown.get_data(as_text=True).splitlines()
    check("Markdown downloads with matching sources and evidence citations",
          markdown.status_code == 200 and "Cited evidence: **Simulated**." in " ".join(lines)
          and sum("| Simulated |" in line for line in lines) == provenance["simulated_entries"]
          and {int(line.split("|")[1].strip().removeprefix("▸ ")) for line in lines if line.startswith("| ▸ ")} == cited)
    page = admin.get(case_path).get_data(as_text=True)
    check("finding citations link to their simulated timeline rows",
          all(f'href="#evidence-{seq}"' in page and f'id="evidence-{seq}"' in page for seq in cited))
    check("Alerts and Incidents display the synthetic evidence source",
          all(b">Simulated</span>" in admin.get(path).data for path in ("/soc/alerts", "/soc/incidents")))

    standard = seeds["user"]
    csrf_post(user, "/login", data={k: standard[k] for k in ("username", "password")})
    check("administrator access and standard-user denial come from the same local address",
          admin.get("/admin").status_code == 200 and user.get("/admin").status_code == 403)
    mixed = admin.get(case_path + "/report.json").get_json()
    check("authorized administrator activity stays visible as context without affecting case impact",
          any(e["actor"] == "admin" and e["src_ip"] == "127.0.0.1" and e["path"] == "/admin"
              and e["event_type"] == "access.granted" and not e["attributed"] for e in mixed["timeline"])
          and mixed["actor"]["accounts"] == ["jdoe"]
          and mixed["impact"]["successful_auth"] == 1 and mixed["impact"]["privileged_access"] == 0
          and mixed["impact"]["verdict"] == "partial")
    mixed_md = admin.get(case_path + "/report.md").get_data(as_text=True).splitlines()
    md_simulated = sum("| Simulated |" in line for line in mixed_md)
    md_observed = sum("| Locally observed |" in line for line in mixed_md)
    # Each export request records its own authorization. Compare cited sources
    # and verify the context counts against the rows in each snapshot.
    check("mixed cited evidence is labeled in both exports and both lists",
          mixed["provenance"]["cited_sources"] == ["live", "simulated"]
          and mixed["provenance"]["cited_source_label"] == "Mixed"
          and "Cited evidence: **Mixed**." in " ".join(mixed_md)
          and md_simulated == mixed["provenance"]["simulated_entries"]
          and mixed["provenance"]["locally_observed_entries"] > 0 and md_observed > 0
          and f"Timeline: {md_simulated} simulated, {md_observed} locally observed." in " ".join(mixed_md)
          and all(b">Mixed</span>" in admin.get(path).data for path in ("/soc/alerts", "/soc/incidents?status=open")))

    with app.app_context():
        changed_seq = min(cited)
        tamper_with_entry(changed_seq)
    failed = admin.get(case_path + "/report.json").get_json()
    failed_md = admin.get(case_path + "/report.md").get_data(as_text=True)
    check("both export formats carry the broken entry number after deliberate tampering",
          not failed["integrity"]["intact"] and failed["integrity"]["broken_at"] == changed_seq
          and f"FAILED — chain breaks at entry #{changed_seq}" in failed_md)


def check_web_app(app):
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
        fired = {r["rule_id"] for r in query("SELECT DISTINCT rule_id FROM alerts")}
        check("PRIV-001 fired on refusals", "PRIV-001" in fired)
        check("PRIV-002 escalated to critical",
              query("SELECT 1 FROM alerts WHERE rule_id='PRIV-002' AND severity='critical'",
                    one=True) is not None)

        for key in SCENARIOS:
            outcome = run(key)
            check(f"scenario '{key}' produced alerts", outcome["alerts"] > 0)

        fired = {r["rule_id"] for r in query("SELECT DISTINCT rule_id FROM alerts")}
        expected = {"AUTH-001", "AUTH-002", "AUTH-003", "AUTH-004",
                    "SESS-001", "SESS-002", "SESS-003", "SESS-004",
                    "PRIV-001", "PRIV-002", "PRIV-003"}
        missing = expected - fired
        check(f"all 11 rules fire (missing: {sorted(missing) or 'none'})", not missing)

        check("simulated entries are labelled",
              query("SELECT 1 FROM audit_log WHERE source='simulated'", one=True) is not None)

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
        before = query("SELECT COUNT(*) c FROM audit_log WHERE event_type='recon.sensitive_path'",
                       one=True)["c"]
    anon.get("/.env")
    with app.app_context():
        after = query("SELECT COUNT(*) c FROM audit_log WHERE event_type='recon.sensitive_path'",
                      one=True)["c"]
    check("sensitive 404 path is logged as reconnaissance", after > before)

    r = csrf_post(admin, "/logout")
    check("logout redirects", r.status_code == 302)
    check("session is dead after logout", admin.get("/soc").status_code == 302)



def main() -> int:
    RESULTS.clear()
    with TemporaryDirectory(prefix="sentrylab-qa-") as directory:
        for name, checks in (("web", check_web_app), ("audit", check_concurrent_appends),
                             ("report", check_report_provenance)):
            app = create_app(str(Path(directory) / f"{name}.db"))
            bootstrap(app)
            checks(app)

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
