# SentryLab — QA guide

Covers setup, troubleshooting, the automated suite, and a manual test plan you can work
through by hand.

---

## 1. Where things live

After unzipping, everything sits in a single folder called `sentrylab`:

```
sentrylab/
├── app.py              ← run this
├── qa_smoke.py         ← automated test suite
├── requirements.txt
├── pyproject.toml      Python version and package metadata
├── README.md
├── QA.md               ← this file
├── schema.sql
├── audit.py            hash-chained log + integrity verification
├── detect.py           11 detection rules
├── incidents.py        alert correlation
├── forensics.py        report assembly and export
├── auth.py             sessions, roles, anomaly sensors
├── simulator.py        scenario generator
├── seed.py             the two accounts
├── static/             stylesheet and favicon
├── templates/          16 Jinja templates
└── instance/           created on first run — holds sentrylab.db
```

**Imports are flat, so you must run from inside the folder.**

```bash
cd sentrylab
python3 --version                    # must be 3.10+
python3 -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
python -m pip install -r requirements.txt
python app.py
```

Then open <http://127.0.0.1:5050>.

| Account | Password | Role |
|---|---|---|
| `admin` | `Admin#Lab2024` | administrator |
| `jdoe` | `Analyst#Lab2024` | standard user |

---

## 2. If something is not working

| Symptom | Cause | Fix |
|---|---|---|
| `Address already in use` | Another process owns port 5050 | Start with another port, for example `SENTRYLAB_PORT=8080 python app.py` |
| `ModuleNotFoundError: No module named 'db'` / `'auth'` | Running from the wrong directory | `cd` into the `sentrylab` folder first — imports are flat, not packaged |
| `TypeError: unsupported operand type(s) for \|` | Python older than 3.10 | Needs 3.10+. Check with `python3 --version` |
| `ModuleNotFoundError: No module named 'flask'` | Dependency missing | `pip install -r requirements.txt`, or `pip install flask --break-system-packages` on Debian/Ubuntu |
| Interface looks unstyled, wrong fonts | Offline, so Google Fonts did not load | Cosmetic only — it falls back to system fonts. Layout and colours are unaffected |
| Console shows zeroes, no incidents | No traffic yet — not a bug | Sign in as `jdoe` and request `/admin`, or run a scenario from **Security operations → Scenarios** |
| Old data keeps reappearing | The database persists between runs | Delete `instance/sentrylab.db` and restart |
| `jdoe` cannot sign in with the right password | Lockout engaged after 5 failed attempts | Wait 5 minutes, or sign in as `admin` → **Accounts** → Unlock |
| Session anomaly rules never fire in a browser | All browser traffic comes from `127.0.0.1`, so the origin never changes | Use the curl commands in TC-E below, which set `X-Forwarded-For` |

To reset completely:

```bash
rm -rf instance __pycache__
python app.py
```

---

## 3. Automated suite

```bash
cd sentrylab
python qa_smoke.py
```

72 checks across unauthenticated access, credential handling, the authorization boundary,
all 11 detection rules, chain integrity, report generation, and web hardening. Runs against a throwaway
database, needs no server, and exits non-zero on any failure — so it drops straight into CI.

Expected tail:

```
============================================================
72/72 passed
============================================================
```

Run this first. If it passes and the UI still misbehaves, the problem is environmental
(port, browser cache, fonts) rather than in the application.

---

## 4. Manual test plan

Each case is independent unless noted. **Pass** means the expected result is observed exactly.

### TC-A · Smoke

| # | Step | Expected |
|---|---|---|
| A1 | Start the app, open `/` | Redirects to `/login` |
| A2 | Sign in as `admin` | Lands on `/dashboard`, rail shows Administration and Security operations groups |
| A3 | Sign in as `jdoe` (separate browser or private window) | Lands on `/dashboard`, rail shows **only** the Application group |
| A4 | Resize to phone width | Rail collapses to a horizontal bar, tables scroll horizontally, nothing clips |
| A5 | Tab through the login form | Focus ring visible on every control |

### TC-B · Authentication

| # | Step | Expected |
|---|---|---|
| B1 | Sign in with a wrong password | 401, message *"Sign-in failed. Check the username and password."* |
| B2 | Sign in with username `ghost` | **Identical** message to B1 — no account enumeration through error text |
| B3 | Fail `jdoe` 5 times, then use the correct password | *"This account is temporarily locked"* — lockout beats a valid credential |
| B4 | As `admin`, open **Accounts** | `jdoe` shows a failed streak and a lock time |
| B5 | Click Unlock, retry `jdoe` with the correct password | Signs in normally |
| B6 | Sign out, press Back | Does not return to a signed-in page; `/dashboard` redirects to login |

### TC-C · Authorization boundary — the core test

| # | Step | Expected |
|---|---|---|
| C1 | As `jdoe`, request `/admin` | **403**, not a redirect and not a 404 |
| C2 | Read the 403 page | Names the audit entry number and shows its digest |
| C3 | As `jdoe`, request `/soc`, `/soc/logs`, `/soc/incidents` | All 403 — the console is admin-only |
| C4 | As `jdoe`, request `/admin/users` directly by URL | 403 — no partial data rendered |
| C5 | Sign out entirely, request `/admin` | Redirect to login, **not** a 403 (no information leak about what exists) |
| C6 | As `admin`, request the same paths | All 200 |

> **The key check for C1–C4:** view source on the 403. There must be no administrative data
> in the response body. The refusal happens before any data is read, not after.

### TC-D · Brute force detection

| # | Step | Expected |
|---|---|---|
| D1 | Fail `jdoe` 5 times, sign in as `admin`, open **Alerts** | **AUTH-001** at severity high, citing 5 audit entries |
| D2 | Open the linked incident | Case exists, entity is `actor:jdoe` |
| D3 | Run the **Password spray** scenario | **AUTH-002** (high) and **AUTH-004** (medium) appear |
| D4 | Run the **Credential stuffing** scenario | **AUTH-003** at severity **critical** — success following a failure burst |
| D5 | Fail the same account twice more within 2 minutes | No duplicate AUTH-001 — the 120s cooldown suppresses repeats |

### TC-E · Session anomalies (curl required)

Browser traffic is always `127.0.0.1`, so origin changes cannot occur naturally. Restart the
lab with `SENTRYLAB_TRUST_FORWARDED_FOR=1 python app.py` for this exercise only. The following
commands first fetch the CSRF token and its signed session cookie, then submit both with POSTs.

```bash
# Fetch a CSRF token and retain its signed session cookie
csrf=$(curl -s -c jar.txt http://127.0.0.1:5050/login | \
  sed -n 's/.*name="csrf_token" value="\([^"]*\)".*/\1/p')

# Sign in from the "office"
curl -s -b jar.txt -c jar.txt -X POST http://127.0.0.1:5050/login \
  -H "X-Forwarded-For: 10.20.4.15" -H "User-Agent: OfficeBrowser/1.0" \
  --data-urlencode "csrf_token=$csrf" \
  --data-urlencode "username=jdoe" --data-urlencode "password=Analyst#Lab2024" -o /dev/null

# E1 — same cookie, different origin        → SESS-001 (high)
curl -s -b jar.txt http://127.0.0.1:5050/dashboard \
  -H "X-Forwarded-For: 203.0.113.47" -H "User-Agent: OfficeBrowser/1.0" -o /dev/null

# E2 — same cookie, different client        → SESS-002 (medium)
curl -s -b jar.txt http://127.0.0.1:5050/dashboard \
  -H "X-Forwarded-For: 10.20.4.15" -H "User-Agent: curl/8.0" -o /dev/null

# E3 — sign out, then reuse the dead cookie → SESS-003 (high)
curl -s -b jar.txt -X POST http://127.0.0.1:5050/logout \
  --data-urlencode "csrf_token=$csrf" -o /dev/null
curl -s -b jar.txt http://127.0.0.1:5050/dashboard \
  -H "X-Forwarded-For: 10.20.4.15" -o /dev/null
```

| # | Expected |
|---|---|
| E1 | SESS-001 raised, summary names both the bound and observed addresses |
| E2 | SESS-002 raised, wording flags it as corroborating rather than conclusive |
| E3 | SESS-003 raised; the request is **blocked**, not served |
| E4 | Two sign-ins from different origins within 5 minutes → SESS-004 |
| E5 | Set `REVOKE_ON_ORIGIN_CHANGE=True` in `app.py`, repeat E1 | Session dies immediately — the detection becomes a control |

### TC-F · Forced browsing

| # | Step | Expected |
|---|---|---|
| F1 | As `jdoe`, request `/admin` | PRIV-001 (high) |
| F2 | Also request `/admin/users` and `/admin/settings` | **PRIV-002 escalates the incident to critical** — 3 distinct paths reads as a sweep |
| F3 | Check the incident severity | Upgraded from high to critical, title reflects the worst finding |
| F4 | Signed out, request `/.env` | PRIV-003 at severity **low** — background scanning is noise, correctly rated |
| F5 | Signed in as `jdoe`, request `/.env` | Feeds PRIV-002 instead of PRIV-003 — a known account probing is a different matter |

### TC-G · Evidence integrity

| # | Step | Expected |
|---|---|---|
| G1 | **Evidence integrity** → Verify chain now | Green *Verified*, entry count matches the audit log total |
| G2 | Note the head digest | 64 hex characters |
| G3 | Alter an entry, then verify again | Red *Failed at entry #N*, N is exactly the entry altered |
| G4 | Open **Audit log** and find that entry | Spine severs there: hollow red node, dashed line, red digest, tinted row |
| G5 | Open any incident whose timeline covers that entry | Integrity banner at the top of the report is red and names the same entry |
| G6 | Export that report as Markdown | Integrity section reads FAILED with the same entry number |
| G7 | Edit `instance/sentrylab.db` directly in a SQLite client, change any `outcome` value, verify | Detected — this is the real test, since it bypasses the app entirely |
| G8 | Delete a row from `audit_log` in SQLite, verify | Detected as *link mismatch* rather than *content mismatch* |

> G7 and G8 are the ones that matter. The in-app tamper button is a convenience;
> the property being tested is that out-of-band database edits are caught.

### TC-H · Correlation and reporting

| # | Step | Expected |
|---|---|---|
| H1 | Run the **Full intrusion chain** scenario | One incident, not six — recon, spray, success and escalation land in a single case |
| H2 | Open it | Severity critical; findings listed in order with rule IDs |
| H3 | Check the timeline | Includes entries **no rule fired on**, with cited rows marked ▸ |
| H4 | Cross-check a cited entry number against **Audit log** | Same timestamp, actor, path — the citation resolves |
| H5 | Check the Impact section | Verdict is `contained`, `partial` or `confirmed` and matches what the timeline shows |
| H6 | Check Provenance | States how many entries were simulated |
| H7 | Save analyst notes, reload | Notes persist and appear in the Markdown export |
| H8 | Mark contained, then closed | Status updates; closed incidents stop absorbing new alerts |

### TC-I · Exports

| # | Step | Expected |
|---|---|---|
| I1 | Export Markdown | Downloads as `IR-0001.md`, renders correctly in any Markdown viewer |
| I2 | Export JSON | Valid JSON — check with `python -m json.tool IR-0001.json` |
| I3 | Compare both | Same findings, same evidence numbers, same integrity verdict |
| I4 | Export while the chain is broken | Both formats carry the failure and the broken entry number |

### TC-J · Data handling

| # | Step | Expected |
|---|---|---|
| J1 | Inspect the `sessions` table in SQLite | Only `token_hash` is stored — no raw tokens anywhere |
| J2 | Inspect the `users` table | Passwords are scrypt/pbkdf2 hashes, never plaintext |
| J3 | Check the session cookies in devtools | `HttpOnly` and `SameSite=Lax`; `Secure` is also set over HTTPS |
| J4 | Filter the audit log by `source = simulated` | Every scenario-generated entry is labelled, none missing |

---

## 5. Known behaviour that is not a bug

- **Running several scenarios in a row merges them into one `actor:jdoe` incident.** Correlation
  is entity-based with a 30-minute window, so activity by the same account groups together by
  design. Run scenarios one at a time to see separate cases.
- **Activity span shows `0s` on fast tests.** Real timing, not a display fault — the events
  genuinely occurred within the same second.
- **`simulation.run` entries have no alerts attached.** They are bookkeeping markers and
  deliberately skip the rule engine.
- **`admin` can see the SOC console, `jdoe` cannot.** Correct — a standard user has no business
  reading the audit log. This is the boundary under test, not an oversight.
- **The 403 page tells the user their refusal was logged.** Deliberate. A user who knows the
  record exists and can name it is less likely to keep probing.

---

## 6. Reporting a failure

Useful bug report for this project:

1. Which test case (e.g. `TC-F2`)
2. `python qa_smoke.py` output — pass count and any failing lines
3. `python3 --version` and OS
4. Full traceback from the terminal running `app.py`
5. Whether `instance/sentrylab.db` was fresh or carried over
