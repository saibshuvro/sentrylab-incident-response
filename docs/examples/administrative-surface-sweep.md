# IR-0001 — Systematic probing of restricted routes — jdoe

**Severity** CRITICAL · **Status** open · **Category** Privilege Escalation
**Opened** 2026-12-08T18:46:16.428229Z · **Last activity** 2026-12-08T18:47:12.447787Z · **Span** 56s
**Generated** 2026-12-08T18:49:13.160616Z

## Evidence integrity

VERIFIED — All 20 entries recompute correctly. Chain is unbroken from genesis to head.

Head digest: `c349ffc745ceeef8837865a458b734c69b032522e34ae8e13ce42848ce63dc71`

## Summary

Between 2026-12-08T18:46:16.428229Z and 2026-12-08T18:47:12.447787Z (56s of activity), 6 detection(s) fired on jdoe, triggering rules PRIV-001, PRIV-002. Activity originated from 1 address(es) and touched 1 account(s). First corroborating record is audit entry #5 at 2026-12-08T18:46:16.428229Z. The log records zero successful sign-ins and zero granted administrative requests in scope.

## Impact

Verdict: **contained**. The log records zero successful sign-ins and zero granted administrative requests in scope.

Counts cover the case account and events linked to its sessions. Counts include simulated activity.

- Successful authentications: 0
- Refused requests: 8
- Privileged routes served: 0

## Entity

- Accounts: jdoe
- Origins: 10.20.4.15
- Sessions: S-sim3d9e
- Client: `Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36`

## Detections

| Time | Rule | Severity | Finding | Evidence |
|---|---|---|---|---|
| 2026-12-08T18:46:16.428229Z | PRIV-001 Authenticated user refused at an administrative route | high | 'jdoe' (role: user) requested /admin, which requires role 'admin'. Request was refused. | #5 |
| 2026-12-08T18:46:30.432725Z | PRIV-001 Authenticated user refused at an administrative route | high | 'jdoe' (role: user) requested /admin/users, which requires role 'admin'. Request was refused. | #6 |
| 2026-12-08T18:46:44.437074Z | PRIV-001 Authenticated user refused at an administrative route | high | 'jdoe' (role: user) requested /admin/settings, which requires role 'admin'. Request was refused. | #7 |
| 2026-12-08T18:46:44.437074Z | PRIV-002 Systematic probing of restricted routes | critical | jdoe probed 3 distinct restricted paths (/admin, /admin/settings, /admin/users) in 10 minutes. The spread indicates deliberate enumeration, not accidental navigation. | #5, #6, #7 |
| 2026-12-08T18:46:58.444149Z | PRIV-001 Authenticated user refused at an administrative route | high | 'jdoe' (role: user) requested /admin/export, which requires role 'admin'. Request was refused. | #8 |
| 2026-12-08T18:47:12.447787Z | PRIV-001 Authenticated user refused at an administrative route | high | 'jdoe' (role: user) requested /admin/console, which requires role 'admin'. Request was refused. | #9 |

## Timeline

Entries marked ▸ are cited by a finding. The remaining entries provide context.

| Seq | Time | Actor | Origin | Event | Outcome | Request | Source | Scope |
|---|---|---|---|---|---|---|---|---|
| ▸ 5 | 2026-12-08T18:46:16.428229Z | jdoe | 10.20.4.15 | access.denied | blocked | GET /admin | Simulated | In scope |
| ▸ 6 | 2026-12-08T18:46:30.432725Z | jdoe | 10.20.4.15 | access.denied | blocked | GET /admin/users | Simulated | In scope |
| ▸ 7 | 2026-12-08T18:46:44.437074Z | jdoe | 10.20.4.15 | access.denied | blocked | GET /admin/settings | Simulated | In scope |
| ▸ 8 | 2026-12-08T18:46:58.444149Z | jdoe | 10.20.4.15 | access.denied | blocked | GET /admin/export | Simulated | In scope |
| ▸ 9 | 2026-12-08T18:47:12.447787Z | jdoe | 10.20.4.15 | access.denied | blocked | GET /admin/console | Simulated | In scope |
| 10 | 2026-12-08T18:47:21.451142Z | jdoe | 10.20.4.15 | recon.sensitive_path | blocked | GET /admin/backup.sql | Simulated | In scope |
| 11 | 2026-12-08T18:47:30.452172Z | jdoe | 10.20.4.15 | recon.sensitive_path | blocked | GET /.env | Simulated | In scope |
| 12 | 2026-12-08T18:47:39.453130Z | jdoe | 10.20.4.15 | recon.sensitive_path | blocked | GET /admin.php | Simulated | In scope |

## Techniques observed

- **T1548** Abuse Elevation Control Mechanism
- **T1595.003** Active Scanning: Wordlist Scanning

## Recommended actions

- [PRIV-002] Suspend the account pending review; the breadth of paths rules out accidental navigation.
- [PRIV-002] Check for any restricted route that returned success rather than a refusal.
- [PRIV-002] Preserve the full evidence range for the investigating team.
- [PRIV-001] Confirm the authorization check held and no administrative data was returned.
- [PRIV-001] Review the account's history for earlier probing of restricted routes.
- [PRIV-001] Establish intent with the account owner before escalating to a disciplinary process.

## Provenance

5 of 8 timeline entries are cited by a finding. Cited evidence: **Simulated**.

Timeline: 8 simulated, 0 locally observed. Simulated entries come from the scenario generator. Locally observed entries come from application requests.

The integrity check recomputes the stored chain from genesis and reports its first mismatch. An independently retained head is needed to detect a consistent rewrite or a missing tail.
