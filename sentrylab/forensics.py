"""Forensic report assembly.

Takes an incident and reconstructs the case around it: what fired, what the
actor did before and after, which raw records support each conclusion, and
whether the record itself can be trusted. Exports to Markdown for a written
hand-off and JSON for anything downstream.

The design goal is that a reader who was not present can follow every claim
back to a numbered audit entry, and independently confirm that entry has not
been edited since it was written.
"""

import json

from audit import verify_chain
from db import human_delta, now, query
from detect import SEVERITY_ORDER
from incidents import evidence_seqs, get_incident, incident_alerts

TIMELINE_PADDING = 300  # seconds of context either side of the incident window

REMEDIATION = {
    "AUTH-001": [
        "Reset the credentials for the targeted account and invalidate its live sessions.",
        "Confirm the lockout threshold engaged, and check whether it was reached before or after any success.",
        "Rate-limit authentication at the edge for the source address.",
    ],
    "AUTH-002": [
        "Block or throttle the source address at the perimeter.",
        "Review every account named in the spray for a subsequent successful sign-in.",
        "Require multi-factor authentication, which defeats spraying even when a password is correct.",
    ],
    "AUTH-003": [
        "Treat the account as compromised: reset credentials and revoke all sessions immediately.",
        "Enumerate everything the session touched after the successful sign-in.",
        "Preserve this incident's evidence range before any cleanup.",
    ],
    "AUTH-004": [
        "Return an identical response for unknown and known accounts so failures cannot be distinguished.",
        "Watch for the enumerated names reappearing in later authentication attempts.",
    ],
    "SESS-001": [
        "Revoke the session and force re-authentication.",
        "Bind sessions to a client fingerprint and re-verify on origin change.",
        "Check whether privileged actions occurred after the origin changed.",
    ],
    "SESS-002": [
        "Correlate with origin data before acting; a user agent change alone is weak evidence.",
        "Revoke the session if it coincides with any other session anomaly.",
    ],
    "SESS-003": [
        "Confirm revocation is enforced server-side rather than only clearing the cookie.",
        "Investigate how the holder obtained a token that should no longer work.",
    ],
    "SESS-004": [
        "Contact the account owner to confirm both sessions are theirs.",
        "Revoke the session that does not match their stated location.",
    ],
    "PRIV-001": [
        "Confirm the authorization check held and no administrative data was returned.",
        "Review the account's history for earlier probing of restricted routes.",
        "Establish intent with the account owner before escalating to a disciplinary process.",
    ],
    "PRIV-002": [
        "Suspend the account pending review; the breadth of paths rules out accidental navigation.",
        "Check for any restricted route that returned success rather than a refusal.",
        "Preserve the full evidence range for the investigating team.",
    ],
    "PRIV-003": [
        "No action required in isolation; background scanning is constant on any exposed service.",
        "Escalate only if the same origin later authenticates successfully.",
    ],
}


def _actor_profile(incident, alerts) -> dict:
    accounts = {a["actor"] for a in alerts if a["actor"] and a["actor"] != "anonymous"}
    ips = {a["src_ip"] for a in alerts if a["src_ip"]}

    conditions, params = [], []
    if accounts:
        conditions.append(f"actor IN ({','.join('?' * len(accounts))})")
        params += list(accounts)
    if ips:
        conditions.append(f"src_ip IN ({','.join('?' * len(ips))})")
        params += list(ips)
    if not conditions:
        return {"accounts": [], "origins": [], "user_agents": [], "sessions": []}

    rows = query(
        f"""SELECT DISTINCT user_agent, session_ref, actor_role, actor FROM audit_log
            WHERE ({' OR '.join(conditions)})""",
        tuple(params),
    )
    # An incident keyed on an origin still needs to name whoever was signed in
    # from it, otherwise the entity section reads empty while the timeline is
    # full of a named account.
    accounts |= {r["actor"] for r in rows if r["actor"] and r["actor"] not in ("anonymous", "system")}

    return {
        "accounts": sorted(accounts),
        "origins": sorted(ips),
        "user_agents": sorted({r["user_agent"] for r in rows if r["user_agent"]}),
        "sessions": sorted({r["session_ref"] for r in rows if r["session_ref"]}),
        "roles": sorted({r["actor_role"] for r in rows if r["actor_role"]}),
    }


def _timeline(incident, alerts, profile):
    """Evidence entries plus surrounding activity by the same entity."""
    cited = set(evidence_seqs(incident["id"]))

    conditions, params = [], []
    if profile["accounts"]:
        conditions.append(f"actor IN ({','.join('?' * len(profile['accounts']))})")
        params += profile["accounts"]
    if profile["origins"]:
        conditions.append(f"src_ip IN ({','.join('?' * len(profile['origins']))})")
        params += profile["origins"]

    context = []
    if conditions:
        from db import parse_ts, ts_offset  # noqa: F401
        from datetime import timedelta

        from db import TS_FORMAT, parse_ts as _p

        low = (_p(incident["opened_at"]) - timedelta(seconds=TIMELINE_PADDING)).strftime(TS_FORMAT)
        high = (_p(incident["updated_at"]) + timedelta(seconds=TIMELINE_PADDING)).strftime(TS_FORMAT)
        context = query(
            f"""SELECT * FROM audit_log
                WHERE ({' OR '.join(conditions)}) AND ts BETWEEN ? AND ?
                ORDER BY seq ASC""",
            tuple(params) + (low, high),
        )

    by_seq = {r["seq"]: r for r in context}
    for seq in cited:
        if seq not in by_seq:
            row = query("SELECT * FROM audit_log WHERE seq = ?", (seq,), one=True)
            if row:
                by_seq[seq] = row

    entries = []
    for seq in sorted(by_seq):
        row = by_seq[seq]
        entries.append(
            {
                "seq": seq,
                "ts": row["ts"],
                "actor": row["actor"],
                "actor_role": row["actor_role"],
                "src_ip": row["src_ip"],
                "method": row["method"],
                "path": row["path"],
                "event_type": row["event_type"],
                "outcome": row["outcome"],
                "details": json.loads(row["details"] or "{}"),
                "source": row["source"],
                "entry_hash": row["entry_hash"],
                "cited": seq in cited,
            }
        )
    return entries


def _assess_impact(timeline) -> dict:
    """Did anything the actor attempted actually succeed?"""
    successful_auth = [e for e in timeline if e["event_type"] == "auth.login.success"]
    refused = [e for e in timeline if e["outcome"] == "blocked"]
    privileged = [
        e for e in timeline
        if e["event_type"] == "access.granted" and (e["path"] or "").startswith("/admin")
    ]

    if privileged:
        verdict = "confirmed"
        statement = (
            f"{len(privileged)} administrative route(s) returned data to this entity. "
            "Treat as a successful privilege escalation and scope the exposure."
        )
    elif successful_auth and refused:
        verdict = "partial"
        statement = (
            "The entity authenticated successfully but every subsequent request for a "
            "restricted route was refused. Account access was obtained; elevated access was not."
        )
    elif successful_auth:
        verdict = "partial"
        statement = "The entity authenticated successfully. No refused privileged requests were recorded."
    else:
        verdict = "contained"
        statement = (
            f"No successful authentication is recorded and {len(refused)} request(s) were refused. "
            "The authorization boundary held."
        )

    return {
        "verdict": verdict,
        "statement": statement,
        "successful_auth": len(successful_auth),
        "refused_requests": len(refused),
        "privileged_access": len(privileged),
    }


def _summary(incident, alerts, profile, impact, timeline) -> str:
    entity = incident["actor"] if incident["actor"] and incident["actor"] != "anonymous" else (
        profile["origins"][0] if profile["origins"] else "an unidentified entity"
    )
    duration = human_delta(incident["opened_at"], incident["updated_at"])
    rules = sorted({a["rule_id"] for a in alerts})
    first_cited = next((e for e in timeline if e["cited"]), None)
    detected_at = first_cited["ts"] if first_cited else incident["opened_at"]

    return (
        f"Between {incident['opened_at']} and {incident['updated_at']} ({duration} of activity), "
        f"{len(alerts)} detection(s) fired on {entity}, triggering rules {', '.join(rules)}. "
        f"Activity originated from {len(profile['origins'])} address(es) and touched "
        f"{len(profile['accounts'])} account(s). First corroborating record is audit entry "
        f"#{first_cited['seq'] if first_cited else '—'} at {detected_at}. {impact['statement']}"
    )


def build_report(incident_id: int) -> dict | None:
    incident = get_incident(incident_id)
    if incident is None:
        return None

    alerts = incident_alerts(incident_id)
    profile = _actor_profile(incident, alerts)
    timeline = _timeline(incident, alerts, profile)
    impact = _assess_impact(timeline)
    integrity = verify_chain()

    techniques, seen = [], set()
    for alert in alerts:
        for technique in json.loads(alert["mitre"]):
            if technique["id"] not in seen:
                seen.add(technique["id"])
                techniques.append(technique)

    actions, seen_actions = [], set()
    for rule_id in sorted({a["rule_id"] for a in alerts}, key=lambda r: -SEVERITY_ORDER.get(
        next((a["severity"] for a in alerts if a["rule_id"] == r), "low"), 0
    )):
        for action in REMEDIATION.get(rule_id, []):
            if action not in seen_actions:
                seen_actions.add(action)
                actions.append({"rule_id": rule_id, "action": action})

    simulated = sum(1 for e in timeline if e["source"] == "simulated")

    return {
        "report_id": f"IR-{incident_id:04d}",
        "generated_at": now(),
        "incident": {
            "id": incident["id"],
            "title": incident["title"],
            "category": incident["category"],
            "severity": incident["severity"],
            "status": incident["status"],
            "opened_at": incident["opened_at"],
            "updated_at": incident["updated_at"],
            "closed_at": incident["closed_at"],
            "activity_span": human_delta(incident["opened_at"], incident["updated_at"]),
            "correlation_key": incident["correlation_key"],
            "analyst_notes": incident["analyst_notes"],
        },
        "summary": _summary(incident, alerts, profile, impact, timeline),
        "integrity": integrity,
        "actor": profile,
        "impact": impact,
        "detections": [
            {
                "id": a["id"],
                "ts": a["ts"],
                "rule_id": a["rule_id"],
                "rule_name": a["rule_name"],
                "category": a["category"],
                "severity": a["severity"],
                "summary": a["summary"],
                "evidence": json.loads(a["evidence"]),
                "mitre": json.loads(a["mitre"]),
            }
            for a in alerts
        ],
        "timeline": timeline,
        "mitre": techniques,
        "recommended_actions": actions,
        "provenance": {
            "total_entries": len(timeline),
            "cited_entries": sum(1 for e in timeline if e["cited"]),
            "simulated_entries": simulated,
            "note": (
                "Entries marked simulated were produced by the built-in scenario generator "
                "for exercise purposes and are not records of real user activity."
            ) if simulated else "All entries in this report describe live application activity.",
        },
    }


def to_markdown(report: dict) -> str:
    inc = report["incident"]
    integrity = report["integrity"]
    out = []
    w = out.append

    w(f"# {report['report_id']} — {inc['title']}")
    w("")
    w(f"**Severity** {inc['severity'].upper()} · **Status** {inc['status']} · "
      f"**Category** {inc['category']}")
    w(f"**Opened** {inc['opened_at']} · **Last activity** {inc['updated_at']} · "
      f"**Span** {inc['activity_span']}")
    w(f"**Generated** {report['generated_at']}")
    w("")

    w("## Evidence integrity")
    w("")
    if integrity["intact"]:
        w(f"VERIFIED — {integrity['detail']}")
    else:
        w(f"**FAILED — chain breaks at entry #{integrity['broken_at']} ({integrity['reason']}).** "
          f"{integrity['detail']} Records at or after this point cannot be relied upon.")
    w("")
    w(f"Head digest: `{integrity['head']}`")
    w("")

    w("## Summary")
    w("")
    w(report["summary"])
    w("")

    w("## Impact")
    w("")
    w(f"Verdict: **{report['impact']['verdict']}**. {report['impact']['statement']}")
    w("")
    w(f"- Successful authentications: {report['impact']['successful_auth']}")
    w(f"- Refused requests: {report['impact']['refused_requests']}")
    w(f"- Privileged routes served: {report['impact']['privileged_access']}")
    w("")

    w("## Entity")
    w("")
    actor = report["actor"]
    w(f"- Accounts: {', '.join(actor['accounts']) or '—'}")
    w(f"- Origins: {', '.join(actor['origins']) or '—'}")
    w(f"- Sessions: {', '.join(actor['sessions']) or '—'}")
    for agent in actor["user_agents"]:
        w(f"- Client: `{agent}`")
    w("")

    w("## Detections")
    w("")
    w("| Time | Rule | Severity | Finding | Evidence |")
    w("|---|---|---|---|---|")
    for d in report["detections"]:
        cited = ", ".join(f"#{s}" for s in d["evidence"][:8])
        if len(d["evidence"]) > 8:
            cited += f" (+{len(d['evidence']) - 8})"
        w(f"| {d['ts']} | {d['rule_id']} {d['rule_name']} | {d['severity']} | {d['summary']} | {cited} |")
    w("")

    w("## Timeline")
    w("")
    w("Entries marked ▸ are cited as evidence by a detection. Others are context.")
    w("")
    w("| Seq | Time | Actor | Origin | Event | Outcome | Request |")
    w("|---|---|---|---|---|---|---|")
    for e in report["timeline"]:
        mark = "▸ " if e["cited"] else ""
        request = f"{e['method'] or ''} {e['path'] or ''}".strip() or "—"
        w(f"| {mark}{e['seq']} | {e['ts']} | {e['actor']} | {e['src_ip'] or '—'} | "
          f"{e['event_type']} | {e['outcome']} | {request} |")
    w("")

    w("## Techniques observed")
    w("")
    for t in report["mitre"]:
        w(f"- **{t['id']}** {t['name']}")
    w("")

    w("## Recommended actions")
    w("")
    for a in report["recommended_actions"]:
        w(f"- [{a['rule_id']}] {a['action']}")
    w("")

    if inc["analyst_notes"].strip():
        w("## Analyst notes")
        w("")
        w(inc["analyst_notes"])
        w("")

    w("## Provenance")
    w("")
    p = report["provenance"]
    w(f"{p['cited_entries']} of {p['total_entries']} timeline entries are directly cited by a detection. "
      f"{p['note']}")
    w("")
    w("Each entry above carries a SHA-256 digest committing to the entry before it. "
      "Re-running the integrity check recomputes the chain from genesis and reports the exact "
      "sequence number of any divergence.")

    return "\n".join(out)
