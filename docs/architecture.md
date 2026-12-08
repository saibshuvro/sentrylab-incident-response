# Architecture and rule reference

[Back to SentryLab](../README.md)

```text
request → authentication and authorization sensors → audit log
  → event rules → alerts → incident correlation → case report and exports
```

The app lives in `sentrylab/`. It uses flat imports and runs with `python app.py` from that directory. `requirements.txt` is the install entry point and `pyproject.toml` records the supported Python version and dependency metadata.

| Module | Responsibility |
| --- | --- |
| `app.py` | Flask factory, routes, CSRF checks, and startup |
| `db.py`, `schema.sql`, `seed.py` | SQLite connections, schema, and demo accounts |
| `auth.py` | Server-side sessions, role checks, and request sensors |
| `audit.py` | Atomic audit appends and hash-chain verification |
| `detect.py` | Timestamped rule evaluation and alert cooldowns |
| `incidents.py` | Entity-based alert correlation and case status |
| `forensics.py` | Impact, evidence citations, timeline, and report output |
| `simulator.py` | Local synthetic event generation |
| `templates/`, `static/` | Application and security operations UI |
| `qa_smoke.py` | Automated checks using temporary databases |

## Evidence and authorizations

An audit append acquires a SQLite write transaction before reading the previous digest. The transaction covers the previous digest, next digest, and insert. It commits before rule evaluation, which keeps rule queries outside the chain’s write lock. Existing digests use SHA-256 over the previous digest and canonical JSON of the entry fields. The first row links to a zero digest.

The verifier walks the stored chain in sequence order and reports the earliest content or link mismatch it finds. The integrity page displays the head of the verified snapshot. An independent copy of a trusted head would be needed to detect a consistent rewrite or removal of the tail. The lab stores the chain and its head together.

Sensors record observations. Rules use event timestamps to evaluate those observations and cite the exact input rows. Related alerts group by account when the alert names one, and by source address otherwise. Open cases can absorb related alerts within the correlation window. Account-based reports scope impact to that account and linked sessions. Origin-based reports scope impact to cited events and state the attribution limits of a shared address.

The scenario generator writes `simulated` events. Events recorded from application requests use `live`, displayed as **Locally observed**. The Alerts and Incidents lists derive their source labels from the actual citations. A case with both cited sources is **Mixed**. Timeline entries also carry their own sources and show whether they fall within the impact scope.

Server-side sessions store the SHA-256 digest of a random bearer token. Requests use CSRF protection for POSTs, same-origin login redirects, browser security headers, and server-side role checks. The demo authorization cookie is `HttpOnly` and `SameSite=Lax`, with `Secure` over HTTPS or when explicitly configured.

## Detection rules

| Rule | Signal | Severity |
| --- | --- | --- |
| `AUTH-001` | Repeated failed sign-ins for one account | High |
| `AUTH-002` | Failed sign-ins spread across accounts from one origin | High |
| `AUTH-003` | Successful sign-in following a failure burst | Critical |
| `AUTH-004` | Repeated attempts naming unknown accounts | Medium |
| `SESS-001` | Session observed from a new origin | High |
| `SESS-002` | Client signature changes mid-session | Medium |
| `SESS-003` | Revoked or expired session presented | High |
| `SESS-004` | Concurrent sessions from different origins | Medium |
| `PRIV-001` | Authenticated request refused at an administrative route | High |
| `PRIV-002` | Several distinct restricted routes probed in one window | Critical |
| `PRIV-003` | Unauthenticated request for a restricted route | Low |

The default thresholds and ATT&CK mappings live with the rules in [`detect.py`](../sentrylab/detect.py). Reports include mappings attached to the case’s findings.

## Operating limits

- The lab runs on one SQLite database with serialized audit writes. Detection and correlation run synchronously after an append and use their own writes.
- The server binds to loopback and uses published lab accounts. Production credential provisioning, rate limiting, and TLS termination are outside the lab’s scope.
- Forwarded addresses are distrusted by default. The forwarded-address flag is for controlled local QA or a proxy that supplies trusted headers.
- The console loads Google Fonts when available and falls back to system fonts offline.
