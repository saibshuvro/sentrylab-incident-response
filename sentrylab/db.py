"""SQLite access layer.

Everything in SentryLab stores timestamps as UTC ISO-8601 strings with a fixed
width, which keeps lexicographic string comparison equivalent to chronological
comparison. That lets detection windows be expressed as plain SQL BETWEEN
clauses without pulling a datetime library into every query.
"""

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import current_app, g

TS_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"


def now() -> str:
    """Current UTC time as a sortable ISO-8601 string."""
    return datetime.now(timezone.utc).strftime(TS_FORMAT)


def ts_offset(seconds: float) -> str:
    """A timestamp `seconds` in the past (negative values move into the future)."""
    moment = datetime.now(timezone.utc) - timedelta(seconds=seconds)
    return moment.strftime(TS_FORMAT)


def parse_ts(value: str) -> datetime:
    return datetime.strptime(value, TS_FORMAT).replace(tzinfo=timezone.utc)


def window_start(seconds: int) -> str:
    """Lower bound for a detection window that reaches `seconds` into the past."""
    return ts_offset(seconds)


def shift(ts: str, seconds: float) -> str:
    """Move a stored timestamp `seconds` backwards.

    Detection windows are anchored to the timestamp of the event being
    evaluated rather than to wall-clock time. That keeps the rules correct when
    they run over replayed or backdated events instead of only in real time.
    """
    return (parse_ts(ts) - timedelta(seconds=seconds)).strftime(TS_FORMAT)


def human_delta(start: str, end: str) -> str:
    """Readable duration between two stored timestamps."""
    delta = parse_ts(end) - parse_ts(start)
    total = int(delta.total_seconds())
    if total < 60:
        return f"{total}s"
    if total < 3600:
        return f"{total // 60}m {total % 60}s"
    if total < 86400:
        return f"{total // 3600}h {(total % 3600) // 60}m"
    return f"{total // 86400}d {(total % 86400) // 3600}h"


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(
            current_app.config["DATABASE"],
            detect_types=sqlite3.PARSE_DECLTYPES,
        )
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(_exception=None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db() -> None:
    db = get_db()
    schema = (Path(__file__).parent / "schema.sql").read_text(encoding="utf-8")
    db.executescript(schema)
    db.commit()


def query(sql: str, params=(), one: bool = False):
    cursor = get_db().execute(sql, params)
    rows = cursor.fetchall()
    cursor.close()
    if one:
        return rows[0] if rows else None
    return rows


def execute(sql: str, params=()) -> int:
    db = get_db()
    cursor = db.execute(sql, params)
    db.commit()
    last_id = cursor.lastrowid
    cursor.close()
    return last_id


def register(app) -> None:
    app.teardown_appcontext(close_db)
