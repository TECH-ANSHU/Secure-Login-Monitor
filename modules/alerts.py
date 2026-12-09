"""
modules/alerts.py
=================
Creates and reads security alerts (the security_alerts table).

An alert is a record that a detection rule fired: what happened, from which
IP, against which username, how serious it is, and whether an admin has
resolved it yet.

Duplicate protection: while an attack is running, the same rule fires on
every single failed attempt. Without a cooldown the table would fill with
hundreds of identical rows, so ``create_alert_once`` refuses to insert the
same alert type for the same IP inside ALERT_COOLDOWN_SECONDS.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from flask import current_app

import database

# Allowed severity values, matching the CHECK constraint in the schema.
SEVERITY_LOW = "Low"
SEVERITY_MEDIUM = "Medium"
SEVERITY_HIGH = "High"
SEVERITIES = (SEVERITY_LOW, SEVERITY_MEDIUM, SEVERITY_HIGH)

STATUS_OPEN = "Open"
STATUS_RESOLVED = "Resolved"

# Alert type names - also used as the "rule id" shown in the UI.
ALERT_BRUTE_FORCE = "brute_force"
ALERT_BURST = "rapid_failure_burst"
ALERT_SPRAY = "username_spray"
ALERT_REPEAT = "repeated_failures"
ALERT_REPEAT_OFFENDER = "repeat_offender"
ALERT_UNUSUAL_HOURS = "unusual_hours"


# ---------------------------------------------------------------------------
# Creating alerts
# ---------------------------------------------------------------------------
def create_alert(alert_type: str, username: str | None, ip_address: str | None,
                 severity: str, description: str,
                 now: datetime | None = None) -> int:
    """Insert one alert row and return its id."""
    if severity not in SEVERITIES:
        raise ValueError(f"Invalid severity: {severity}")
    return database.execute(
        "INSERT INTO security_alerts"
        " (alert_type, username, ip_address, severity, description, timestamp, status)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        (alert_type, username, ip_address, severity, description,
         database.to_db_time(now), STATUS_OPEN),
    )


def recent_similar_alert(alert_type: str, ip_address: str | None,
                         since: datetime) -> bool:
    """True if the same rule already fired for this IP at/after ``since``."""
    if ip_address is None:
        row = database.query_one(
            "SELECT 1 FROM security_alerts"
            " WHERE alert_type = ? AND ip_address IS NULL AND timestamp >= ? LIMIT 1",
            (alert_type, database.to_db_time(since)),
        )
    else:
        row = database.query_one(
            "SELECT 1 FROM security_alerts"
            " WHERE alert_type = ? AND ip_address = ? AND timestamp >= ? LIMIT 1",
            (alert_type, ip_address, database.to_db_time(since)),
        )
    return row is not None


def create_alert_once(alert_type: str, username: str | None, ip_address: str | None,
                      severity: str, description: str,
                      now: datetime | None = None,
                      cooldown_seconds: int | None = None) -> int | None:
    """Create an alert unless the same one fired recently.

    Returns the new alert id, or None when a duplicate was suppressed.
    """
    now = now or database.utc_now()
    if cooldown_seconds is None:
        cooldown_seconds = int(current_app.config.get("ALERT_COOLDOWN_SECONDS", 600))

    since = now - timedelta(seconds=cooldown_seconds)
    if recent_similar_alert(alert_type, ip_address, since):
        return None
    return create_alert(alert_type, username, ip_address, severity, description, now)


# ---------------------------------------------------------------------------
# Reading alerts
# ---------------------------------------------------------------------------
def list_alerts(status: str | None = None, limit: int = 100, offset: int = 0) -> list:
    if status in (STATUS_OPEN, STATUS_RESOLVED):
        return database.query_all(
            "SELECT * FROM security_alerts WHERE status = ?"
            " ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?",
            (status, limit, offset),
        )
    return database.query_all(
        "SELECT * FROM security_alerts ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?",
        (limit, offset),
    )


def recent_alerts(limit: int = 8) -> list:
    return list_alerts(limit=limit)


def get_alert(alert_id: int):
    return database.query_one("SELECT * FROM security_alerts WHERE id = ?", (int(alert_id),))


def count_alerts(status: str | None = None) -> int:
    if status:
        row = database.query_one(
            "SELECT COUNT(*) AS c FROM security_alerts WHERE status = ?", (status,)
        )
    else:
        row = database.query_one("SELECT COUNT(*) AS c FROM security_alerts")
    return int(row["c"]) if row else 0


def open_alerts_count() -> int:
    return count_alerts(STATUS_OPEN)


def count_alerts_for_ip(ip_address: str, window_seconds: int,
                        now: datetime | None = None) -> int:
    """How many alerts already point at this IP inside the window."""
    now = now or database.utc_now()
    since = database.to_db_time(now - timedelta(seconds=window_seconds))
    row = database.query_one(
        "SELECT COUNT(*) AS c FROM security_alerts"
        " WHERE ip_address = ? AND timestamp >= ?",
        (ip_address, since),
    )
    return int(row["c"]) if row else 0


def counts_by_severity() -> dict:
    """{'Low': n, 'Medium': n, 'High': n} - used by the dashboard chart."""
    result = {severity: 0 for severity in SEVERITIES}
    for row in database.query_all(
        "SELECT severity, COUNT(*) AS c FROM security_alerts GROUP BY severity"
    ):
        result[row["severity"]] = int(row["c"])
    return result


def counts_by_type() -> list:
    return database.query_all(
        "SELECT alert_type, COUNT(*) AS c FROM security_alerts"
        " GROUP BY alert_type ORDER BY c DESC"
    )


# ---------------------------------------------------------------------------
# Admin actions
# ---------------------------------------------------------------------------
def resolve_alert(alert_id: int) -> bool:
    """Mark an alert Resolved. Returns True if a row changed."""
    changed = database.execute(
        "UPDATE security_alerts SET status = ? WHERE id = ? AND status = ?",
        (STATUS_RESOLVED, int(alert_id), STATUS_OPEN),
    )
    return bool(changed)
