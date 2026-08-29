"""Tamper-evident audit log.

Every entry commits to the entry before it:

    entry_hash = SHA256( prev_hash || canonical_json(entry_fields) )

The first entry chains from GENESIS_HASH (64 zeroes). Because each digest
covers its predecessor, editing or deleting any historical row invalidates
every digest after it. Verification walks the chain forward and reports the
exact sequence number where the recomputed digest stops matching the stored
one, which is what turns "someone changed the logs" from a suspicion into a
provable fact with a location.

This is deliberately a single-writer, append-only design. It detects tampering;
it does not prevent it. Preventing it needs an append-only medium or an
external notary (e.g. periodically publishing the head digest somewhere the
application cannot reach). The head digest is exposed on the integrity page so
that anchoring step is easy to bolt on.
"""

import hashlib
import json

from db import execute, get_db, now, query

GENESIS_HASH = "0" * 64

# Fields covered by the digest. Order is fixed; adding a field here changes
# every future digest but leaves historical entries verifiable.
SIGNED_FIELDS = (
    "ts",
    "actor",
    "actor_role",
    "session_ref",
    "src_ip",
    "user_agent",
    "method",
    "path",
    "event_type",
    "outcome",
    "details",
    "source",
)


def canonical(payload: dict) -> str:
    """Deterministic JSON so the same logical entry always hashes identically."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_hash(prev_hash: str, entry: dict) -> str:
    body = {field: (entry.get(field) if entry.get(field) is not None else "") for field in SIGNED_FIELDS}
    material = f"{prev_hash}{canonical(body)}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def head_hash() -> str:
    row = query("SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1", one=True)
    return row["entry_hash"] if row else GENESIS_HASH


def record(
    event_type: str,
    outcome: str = "info",
    *,
    actor: str = "anonymous",
    actor_role: str | None = None,
    session_ref: str | None = None,
    src_ip: str | None = None,
    user_agent: str | None = None,
    method: str | None = None,
    path: str | None = None,
    details: dict | None = None,
    source: str = "live",
    ts: str | None = None,
    run_detection: bool = True,
):
    """Append one entry to the chain and (by default) run detection over it.

    Returns the stored row so callers can reference its seq as evidence.
    """
    entry = {
        "ts": ts or now(),
        "actor": actor or "anonymous",
        "actor_role": actor_role,
        "session_ref": session_ref,
        "src_ip": src_ip,
        "user_agent": (user_agent or "")[:400],
        "method": method,
        "path": path,
        "event_type": event_type,
        "outcome": outcome,
        "details": canonical(details or {}),
        "source": source,
    }

    prev = head_hash()
    entry["prev_hash"] = prev
    entry["entry_hash"] = compute_hash(prev, entry)

    columns = ", ".join(entry.keys())
    placeholders = ", ".join("?" for _ in entry)
    seq = execute(f"INSERT INTO audit_log ({columns}) VALUES ({placeholders})", tuple(entry.values()))

    row = query("SELECT * FROM audit_log WHERE seq = ?", (seq,), one=True)

    if run_detection:
        # Imported lazily: detect.py reads from audit_log, so a module-level
        # import would create a cycle.
        from detect import evaluate

        evaluate(row)

    return row


def verify_chain(limit: int | None = None) -> dict:
    """Recompute the whole chain and report the first divergence, if any."""
    sql = "SELECT * FROM audit_log ORDER BY seq ASC"
    if limit:
        sql += f" LIMIT {int(limit)}"
    rows = query(sql)

    expected_prev = GENESIS_HASH
    for row in rows:
        entry = {field: row[field] for field in SIGNED_FIELDS}

        if row["prev_hash"] != expected_prev:
            return {
                "intact": False,
                "checked": len(rows),
                "head": head_hash(),
                "broken_at": row["seq"],
                "reason": "link mismatch",
                "detail": (
                    f"Entry {row['seq']} claims to follow {row['prev_hash'][:16]}… but the "
                    f"actual preceding digest is {expected_prev[:16]}… — an entry was "
                    "inserted, removed, or reordered."
                ),
                "expected": expected_prev,
                "found": row["prev_hash"],
            }

        recomputed = compute_hash(row["prev_hash"], entry)
        if recomputed != row["entry_hash"]:
            return {
                "intact": False,
                "checked": len(rows),
                "head": head_hash(),
                "broken_at": row["seq"],
                "reason": "content mismatch",
                "detail": (
                    f"Entry {row['seq']} recomputes to {recomputed[:16]}… but stores "
                    f"{row['entry_hash'][:16]}… — the fields were edited after write."
                ),
                "expected": recomputed,
                "found": row["entry_hash"],
            }

        expected_prev = row["entry_hash"]

    return {
        "intact": True,
        "checked": len(rows),
        "head": expected_prev,
        "broken_at": None,
        "reason": None,
        "detail": f"All {len(rows)} entries recompute correctly. Chain is unbroken from genesis to head.",
    }


def chain_status_for_rows(rows) -> dict:
    """Per-row verification used by the log viewer to draw the chain spine."""
    status = {}
    for row in rows:
        entry = {field: row[field] for field in SIGNED_FIELDS}
        status[row["seq"]] = compute_hash(row["prev_hash"], entry) == row["entry_hash"]
    return status


def tamper_with_entry(seq: int, new_outcome: str = "success") -> bool:
    """Deliberately edit a stored row *without* refreshing its digest.

    This exists so the integrity check can be demonstrated end to end: run it,
    then re-verify and watch the chain break at exactly this sequence number.
    It writes directly to the row and intentionally skips record().
    """
    db = get_db()
    cursor = db.execute(
        "UPDATE audit_log SET outcome = ?, details = ? WHERE seq = ?",
        (new_outcome, canonical({"note": "row modified out of band"}), seq),
    )
    db.commit()
    changed = cursor.rowcount > 0
    cursor.close()
    return changed
