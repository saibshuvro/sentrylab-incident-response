"""Forensic report assembly.

Takes an incident and reconstructs the case around it: what fired, what the
actor did before and after, which raw records support each conclusion, and
whether the record itself can be trusted. Exports to Markdown for a written
hand-off and JSON for anything downstream.

The design goal is that a reader who was not present can follow every claim
back to a numbered audit entry and check it against the audit chain.
"""

import json

from audit import source_label, verify_chain
from db import human_delta, now, query, shift
from detect import SEVERITY_ORDER
from incidents import get_incident, incident_alerts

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


def _actor_profile(account, attributed):
    accounts = {e["actor"] for e in attributed if e["actor"] not in ("anonymous", "system")}
    if account:
        accounts.add(account)
    return {
        "accounts": sorted(accounts),
        "origins": sorted({e["src_ip"] for e in attributed if e["src_ip"]}),
        "user_agents": sorted({e["user_agent"] for e in attributed if e["user_agent"]}),
        "sessions": sorted({e["session_ref"] for e in attributed if e["session_ref"]}),
        "roles": sorted({e["actor_role"] for e in attributed if e["actor_role"]}),
    }


def _timeline(incident, account, origins, cited):
    """Keep every available citation and the nearby account or origin context."""
    conditions, params = [], []
    if account:
        conditions.append("actor = ?")
        params.append(account)
    if origins:
        conditions.append(f"src_ip IN ({','.join('?' for _ in origins)})")
        params.extend(origins)

    sql = "SELECT * FROM audit_log WHERE seq IN (SELECT value FROM json_each(?))"
    if conditions:
        sql += f" OR (({' OR '.join(conditions)}) AND ts BETWEEN ? AND ?)"
        params.extend((shift(incident["opened_at"], TIMELINE_PADDING),
                       shift(incident["updated_at"], -TIMELINE_PADDING)))
    rows = query(sql + " ORDER BY seq", (json.dumps(sorted(cited)), *params))

    # Apply a session reference only within its own source. An unrelated named
    # account remains context even when it shares an IP address with the subject.
    sessions = {(r["source"], r["session_ref"]) for r in rows
                if account and r["actor"] == account and r["session_ref"]}
    timeline = []
    for row in rows:
        entry = dict(row)
        entry.pop("prev_hash")
        entry["details"] = json.loads(row["details"] or "{}")
        entry["cited"] = row["seq"] in cited
        if account:
            session = (row["source"], row["session_ref"])
            entry["attributed"] = row["actor"] == account or (
                row["actor"] == "anonymous" and session in sessions
            )
        else:
            entry["attributed"] = entry["cited"]
        timeline.append(entry)
    return timeline


def _assess_impact(entries, account) -> dict:
    """Summarize access recorded within the case's attribution scope."""
    successful_auth = sum(e["event_type"] == "auth.login.success" for e in entries)
    refused = sum(e["outcome"] == "blocked" for e in entries)
    privileged = sum(
        e["event_type"] == "access.granted" and (
            e["path"] == "/admin" or (e["path"] or "").startswith("/admin/")
        )
        for e in entries
    )

    if privileged:
        verdict = "confirmed"
        statement = "The log records granted administrative requests in scope. Review whether the access was expected."
    elif successful_auth:
        verdict = "partial"
        statement = "The log records successful sign-ins and zero granted administrative requests in scope."
    else:
        verdict = "contained"
        statement = "The log records zero successful sign-ins and zero granted administrative requests in scope."

    scope = (
        "Counts cover the case account and events linked to its sessions."
        if account else
        "Counts cover cited activity from the case origin. A shared address can represent several people."
    )
    if any(e["source"] == "simulated" for e in entries):
        scope += " Counts include simulated activity."

    return {
        "verdict": verdict,
        "statement": statement,
        "scope": scope,
        "successful_auth": successful_auth,
        "refused_requests": refused,
        "privileged_access": privileged,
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
    detections = [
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
    ]

    cited = {seq for finding in detections for seq in finding["evidence"]}
    key_type, _, key_value = incident["correlation_key"].partition(":")
    account = key_value if key_type == "actor" else None
    origins = sorted({a["src_ip"] for a in alerts if a["src_ip"]})
    timeline = _timeline(incident, account, origins, cited)
    attributed = [entry for entry in timeline if entry["attributed"]]
    profile = _actor_profile(account, attributed)
    impact = _assess_impact(attributed, account)
    for entry in timeline:
        del entry["session_ref"], entry["user_agent"]
    integrity = verify_chain()

    techniques, seen = [], set()
    for finding in detections:
        for technique in finding["mitre"]:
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

    cited_entries = [e for e in timeline if e["cited"]]
    cited_sources = sorted({e["source"] for e in cited_entries})
    simulated = sum(e["source"] == "simulated" for e in timeline)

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
        "detections": detections,
        "timeline": timeline,
        "mitre": techniques,
        "recommended_actions": actions,
        "provenance": {
            "total_entries": len(timeline),
            "cited_entries": len(cited_entries),
            "cited_sources": cited_sources,
            "cited_source_label": source_label(",".join(cited_sources)),
            "simulated_entries": simulated,
            "locally_observed_entries": len(timeline) - simulated,
            "note": "Simulated entries come from the scenario generator. Locally observed entries come from application requests.",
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
    w(report["impact"]["scope"])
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
    w("Entries marked ▸ are cited by a finding. The remaining entries provide context.")
    w("")
    w("| Seq | Time | Actor | Origin | Event | Outcome | Request | Source | Scope |")
    w("|---|---|---|---|---|---|---|---|---|")
    for e in report["timeline"]:
        mark = "▸ " if e["cited"] else ""
        request = f"{e['method'] or ''} {e['path'] or ''}".strip() or "—"
        scope = "In scope" if e["attributed"] else "Context"
        w(f"| {mark}{e['seq']} | {e['ts']} | {e['actor']} | {e['src_ip'] or '—'} | "
          f"{e['event_type']} | {e['outcome']} | {request} | {source_label(e['source'])} | {scope} |")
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
    w(f"{p['cited_entries']} of {p['total_entries']} timeline entries are cited by a finding. "
      f"Cited evidence: **{p['cited_source_label']}**.")
    w("")
    w(f"Timeline: {p['simulated_entries']} simulated, {p['locally_observed_entries']} locally observed. "
      f"{p['note']}")
    w("")
    w("The integrity check recomputes the stored chain from genesis and reports its first mismatch. "
      "An independently retained head is needed to detect a consistent rewrite or a missing tail.")

    return "\n".join(out)
