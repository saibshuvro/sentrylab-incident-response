"""Alert correlation.

Alerts are cheap and numerous; incidents are what a human actually works. This
module groups alerts into incidents keyed on the acting entity — the account
where one is known, otherwise the source address.

Entity-centric grouping is the point. A brute-force burst, the sign-in that
follows it, and the admin routes that account then reaches for are three
different rules firing, but one story. Grouping by rule instead of by actor
would scatter that story across three tickets and lose the sequence, which is
exactly the thing an investigator needs.
"""

from db import execute, now, query, shift
from detect import SEVERITY_ORDER

CORRELATION_WINDOW = 1800  # an incident stays open to new alerts for 30 minutes


def correlation_key(actor: str | None, src_ip: str | None) -> str:
    if actor and actor != "anonymous":
        return f"actor:{actor}"
    return f"origin:{src_ip or 'unknown'}"


def _title_for(alert) -> str:
    entity = alert["actor"] if alert["actor"] and alert["actor"] != "anonymous" else alert["src_ip"]
    return f"{alert['rule_name']} — {entity}"


def correlate(alert_id: int) -> int:
    """Attach an alert to an open incident, or open a new one."""
    alert = query("SELECT * FROM alerts WHERE id = ?", (alert_id,), one=True)
    key = correlation_key(alert["actor"], alert["src_ip"])

    incident = query(
        """SELECT * FROM incidents
           WHERE correlation_key = ? AND status != 'closed' AND updated_at >= ?
           ORDER BY id DESC LIMIT 1""",
        (key, shift(alert["ts"], CORRELATION_WINDOW)),
        one=True,
    )

    if incident is None:
        incident_id = execute(
            """INSERT INTO incidents
               (opened_at, updated_at, status, severity, title, category, actor, correlation_key)
               VALUES (?, ?, 'open', ?, ?, ?, ?, ?)""",
            (
                alert["ts"],
                alert["ts"],
                alert["severity"],
                _title_for(alert),
                alert["category"],
                alert["actor"],
                key,
            ),
        )
    else:
        incident_id = incident["id"]
        escalates = SEVERITY_ORDER[alert["severity"]] > SEVERITY_ORDER[incident["severity"]]
        if escalates:
            execute(
                "UPDATE incidents SET severity = ?, title = ?, category = ?, updated_at = ? WHERE id = ?",
                (alert["severity"], _title_for(alert), alert["category"], alert["ts"], incident_id),
            )
        else:
            execute("UPDATE incidents SET updated_at = ? WHERE id = ?", (alert["ts"], incident_id))

    execute("UPDATE alerts SET incident_id = ? WHERE id = ?", (incident_id, alert_id))
    return incident_id


def list_incidents(status: str | None = None):
    sql = """SELECT i.*,
                    (SELECT COUNT(*) FROM alerts a WHERE a.incident_id = i.id) AS alert_count
             FROM incidents i"""
    params = ()
    if status:
        sql += " WHERE i.status = ?"
        params = (status,)
    sql += " ORDER BY i.id DESC"
    return query(sql, params)


def list_incident_evidence_sources(status: str | None = None):
    """Get cited sources for the incident list without loading individual reports."""
    return {
        row["id"]: row["evidence_sources"]
        for row in query(
            """SELECT i.id, GROUP_CONCAT(DISTINCT e.source) AS evidence_sources
               FROM incidents i
               JOIN alerts a ON a.incident_id = i.id
               JOIN json_each(a.evidence) citation
               JOIN audit_log e ON e.seq = citation.value
               WHERE (? IS NULL OR i.status = ?)
               GROUP BY i.id""",
            (status, status),
        )
    }


def get_incident(incident_id: int):
    return query("SELECT * FROM incidents WHERE id = ?", (incident_id,), one=True)


def incident_alerts(incident_id: int):
    return query("SELECT * FROM alerts WHERE incident_id = ? ORDER BY id ASC", (incident_id,))


def set_status(incident_id: int, status: str) -> None:
    closed_at = now() if status == "closed" else None
    execute(
        "UPDATE incidents SET status = ?, updated_at = ?, closed_at = ? WHERE id = ?",
        (status, now(), closed_at, incident_id),
    )


def save_notes(incident_id: int, notes: str) -> None:
    execute(
        "UPDATE incidents SET analyst_notes = ?, updated_at = ? WHERE id = ?",
        (notes, now(), incident_id),
    )


def stats() -> dict:
    def scalar(sql, params=()):
        row = query(sql, params, one=True)
        return row[0] if row else 0

    return {
        "events": scalar("SELECT COUNT(*) FROM audit_log"),
        "alerts": scalar("SELECT COUNT(*) FROM alerts"),
        "open_incidents": scalar("SELECT COUNT(*) FROM incidents WHERE status = 'open'"),
        "critical": scalar("SELECT COUNT(*) FROM incidents WHERE severity = 'critical' AND status != 'closed'"),
    }
