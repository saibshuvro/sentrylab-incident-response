# SentryLab

A small two-role web application with a complete detection and forensics pipeline behind it.
One account should reach the admin area; the other should not. Every authorization decision —
allowed or refused — is written to a hash-chained audit log. Rules run over that log, alerts
correlate into incidents, and incidents render as forensic reports that cite the raw entries
behind every claim.

Flask + SQLite. Python 3.10+ is required; the requirement is declared in `pyproject.toml`.
No build step, one application dependency, runs in about ten seconds.

```bash
cd sentrylab                         # imports are flat — run from inside the folder
python3 --version                    # must be 3.10+
python3 -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
python -m pip install -r requirements.txt
python app.py                        # → http://127.0.0.1:5050
python qa_smoke.py                   # 72 automated checks, no server needed
```

Port 5050 avoids the macOS AirPlay Receiver conflict. Override it without editing code with
`SENTRYLAB_PORT=8080 python app.py`. `QA.md` has the full test plan and troubleshooting table.

| Account | Password | Role |
|---|---|---|
| `admin` | `Admin#Lab2024` | administrator |
| `jdoe` | `Analyst#Lab2024` | standard user |

---

## Ninety-second walkthrough

1. Sign in as **jdoe** and request `/admin`, `/admin/users`, `/admin/settings`.
   Each is refused with a 403 that names the audit entry recording it.
2. Sign out, sign in as **admin**, open **Security operations → Incidents**.
   PRIV-001 fired on each refusal and PRIV-002 escalated the case to critical once three
   distinct restricted paths had been touched — the spread is what separates a misclick
   from a sweep.
3. Open the incident. You get a summary, an impact verdict, the entity profile, every finding
   with the entry numbers it rests on, a reconstructed timeline including activity no rule
   fired on, MITRE ATT&CK mapping, and remediation steps. Export as Markdown or JSON.
4. Go to **Evidence integrity**, alter any entry, and verify again. The chain severs at exactly
   that sequence number — on this page, on the audit log's spine, and in the integrity
   attestation at the top of every report drawing on that entry.
5. **Scenarios** generates telemetry for five attack patterns if you would rather not produce
   it by hand.

---

## How it fits together

```
request ──▶ sensors ──▶ audit_log ──▶ rules ──▶ alerts ──▶ incidents ──▶ report
            auth.py     hash-chained  detect   dedupe &    entity        forensics.py
            app.py      append-only   .py      severity    correlation
```

| File | Responsibility |
|---|---|
| `audit.py` | Hash-chained append-only log; integrity verification |
| `detect.py` | 11 rules across credential access, session integrity, privilege boundary |
| `incidents.py` | Alert-to-incident correlation |
| `forensics.py` | Report assembly, timeline reconstruction, Markdown/JSON export |
| `auth.py` | Sessions, credential verification, role enforcement, anomaly sensors |
| `simulator.py` | Scenario generator |
| `app.py` | Routes for the user app, admin area, and SOC console |
| `qa_smoke.py` | 72 automated checks across the pipeline and web hardening |

**Sensors never judge.** `auth.py` writes "this session presented from a different address" and
stops there. Whether that is an attack is decided by `detect.py`. Keeping the two apart means
rules can be retuned or replayed over historical data without touching the code that produced
the evidence, and it keeps thresholds reviewable in one diff instead of scattered through
request handlers.

---

## Detection rules

| Rule | Fires on | Severity | ATT&CK |
|---|---|---|---|
| AUTH-001 | 5 failures against one account in 5 min | high | T1110.001 |
| AUTH-002 | 3+ distinct accounts probed from one origin in 10 min | high | T1110.003 |
| AUTH-003 | Success following a failure burst | critical | T1110, T1078 |
| AUTH-004 | 4+ attempts naming accounts that do not exist | medium | T1589.002 |
| SESS-001 | Live session presenting from a new origin | high | T1550.004 |
| SESS-002 | Client fingerprint changed mid-session | medium | T1550.004 |
| SESS-003 | Revoked or expired token replayed | high | T1539 |
| SESS-004 | Concurrent sessions from separate origins | medium | T1078 |
| PRIV-001 | Authenticated user refused at an admin route | high | T1548 |
| PRIV-002 | 3+ distinct restricted paths probed in 10 min | critical | T1595.003, T1548 |
| PRIV-003 | Unauthenticated request for a restricted path | low | T1595.003 |

Windows are anchored to each event's own timestamp rather than wall-clock time, so the engine
produces identical output whether it runs live or over backdated events.

---

## Design decisions worth explaining

**The audit log is hash-chained.** Each entry's digest covers the entry before it, so editing
any historical row invalidates every digest after it. Verification walks forward from genesis
and reports the exact sequence number where recomputation first diverges — which turns "someone
changed the logs" from a suspicion into a located, provable fact.

This is *detection, not prevention*. The chain proves a record changed and says where; it
cannot stop the write. Preventing that needs append-only storage or an external notary holding
the head digest, which is why the head digest is surfaced on the console rather than buried.

**Incidents correlate by entity, not by rule.** A brute-force burst, the sign-in that follows
it, and the restricted routes that account then reaches for are three rules firing but one
story. Grouping by rule would scatter that story across three tickets and destroy the sequence,
which is the thing an investigator most needs.

**Reports include context, not just evidence.** The timeline carries every record by the entity
across the incident window, including activity nothing fired on, with cited entries marked. The
useful detail is often in what the rules *didn't* flag.

**Sessions are server-side.** The authentication cookie holds a random 256-bit token; only its SHA-256 is
stored, so a database dump yields no usable sessions. Each session records the origin and client
it was issued to, which is what makes the SESS rules possible at all. Cookies are `HttpOnly`,
`SameSite=Lax`, and automatically marked `Secure` on HTTPS.

**Browser-facing controls are fail-closed.** Every POST requires a per-session CSRF token,
post-login redirects accept only same-origin absolute paths, and responses carry CSP, framing,
content-type, referrer, and permissions policies. HSTS is added when the request is HTTPS.

**The refusal page names its own audit entry.** A user who knows the refusal was recorded, and
can name the record, is far less likely to keep probing — and an authorised tester gets a
reference to pivot on.

---

## The scenario generator

`simulator.py` writes the *records* an attack leaves behind into the same log the live
application uses, so rules, correlation, and reporting all run over it unmodified. It does not
exploit anything — there is no vulnerability here to exploit, which is the point. The
authorization boundary genuinely holds; what is being exercised is whether the boundary being
tested is *noticed, correlated, and reportable*.

Generated entries are stamped `simulated` and stay labelled through alerts, incidents, and the
provenance section of every report, so exercise data can never be mistaken for a record of real
user activity.

The live path produces identical records. Signing in as `jdoe` and walking `/admin` by hand
raises the same PRIV-001 and PRIV-002 as the scripted sweep.

---

## Known limits

Honest scoping, since this is a demonstration rather than a product:

- **Single-node, single-writer.** The chain assumes one writer. Concurrent writers need a
  sequencer or a per-shard chain with periodic cross-anchoring.
- **No external anchoring.** An attacker with write access could rewrite the log *and* recompute
  every digest. Anchoring the head digest somewhere the application cannot reach closes this;
  the hook is there, the notary is not.
- **Detection runs synchronously on the request path.** Fine at this scale, wrong past a few
  hundred requests a second — that wants a queue and a separate worker.
- **Forwarded addresses are distrusted by default.** Set `SENTRYLAB_TRUST_FORWARDED_FOR=1` only
  for the documented local session-anomaly exercise or behind a proxy you control. Otherwise a
  caller could choose their apparent origin and defeat address-based rules.
- **No rate limiting or TLS termination.** Out of scope for a local lab; both are table stakes
  for anything reachable. When HTTPS is terminated upstream, set
  `SENTRYLAB_SECURE_COOKIES=1` so both application cookies are always marked `Secure`.
- **Lab passwords are in `seed.py`** and printed at startup. Real provisioning happens out of
  band with a forced change on first sign-in.

---

## Fonts

The interface pulls Archivo, JetBrains Mono, and Newsreader from Google Fonts and falls back to
system stacks offline. Machine data is always monospace; the analyst narrative in reports is
serif — the typeface tells you whether you are reading a record or a conclusion.
