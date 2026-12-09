"""
modules/dashboard.py
====================
The admin dashboard page plus the three JSON endpoints the browser polls.

Everything here is admin-only: the blueprint-level ``before_request`` guard
reuses the tested ``admin_required`` decorator, so a normal user gets 403 on
the page *and* on every API endpoint (no data leaks through JSON).
"""

from __future__ import annotations

from datetime import timedelta

from flask import Blueprint, jsonify, render_template

import database
from modules import alerts, monitoring
from modules.auth import admin_required
from modules.detection import ALERT_LABELS, label_for

bp = Blueprint("dashboard", __name__)


@bp.before_request
@admin_required
def _require_admin():
    """Every route in this blueprint requires an admin session."""


# ---------------------------------------------------------------------------
# Aggregation helpers (plain SQL - no ORM)
# ---------------------------------------------------------------------------
def get_stats() -> dict:
    """Headline numbers for the stat cards."""
    conn = database.get_db()

    total_attempts = conn.execute("SELECT COUNT(*) FROM login_logs").fetchone()[0]
    successes = conn.execute(
        "SELECT COUNT(*) FROM login_logs WHERE status = 'success'"
    ).fetchone()[0]
    failures = conn.execute(
        "SELECT COUNT(*) FROM login_logs WHERE status = 'failed'"
    ).fetchone()[0]
    detections = conn.execute(
        "SELECT COUNT(*) FROM security_alerts WHERE alert_type = ?",
        (alerts.ALERT_BRUTE_FORCE,),
    ).fetchone()[0]

    return {
        "users": database.count_users(conn),
        "attempts": int(total_attempts),
        "successes": int(successes),
        "failures": int(failures),
        "brute_force_detections": int(detections),
        "blocked_ips": len(monitoring.active_blocks()),
        "open_alerts": alerts.open_alerts_count(),
        "total_alerts": alerts.count_alerts(),
    }


def hourly_activity(hours: int = 24) -> dict:
    """Success/failure counts per hour for the last ``hours`` hours."""
    hours = max(1, min(int(hours), 168))
    now = database.utc_now().replace(minute=0, second=0, microsecond=0)
    start = now - timedelta(hours=hours - 1)

    rows = database.query_all(
        "SELECT substr(timestamp, 1, 13) AS bucket, status, COUNT(*) AS c"
        "  FROM login_logs"
        " WHERE timestamp >= ?"
        " GROUP BY bucket, status",
        (database.to_db_time(start),),
    )

    buckets: dict[str, dict[str, int]] = {}
    for row in rows:
        entry = buckets.setdefault(row["bucket"], {"success": 0, "failed": 0})
        entry[row["status"]] = int(row["c"])

    labels, success_series, failed_series = [], [], []
    for index in range(hours):
        moment = start + timedelta(hours=index)
        key = moment.strftime("%Y-%m-%d %H")
        counts = buckets.get(key, {"success": 0, "failed": 0})
        labels.append(moment.astimezone().strftime("%H:%M"))
        success_series.append(counts["success"])
        failed_series.append(counts["failed"])

    return {"labels": labels, "success": success_series, "failed": failed_series}


def alert_distribution() -> dict:
    """Alert counts grouped by severity and by rule."""
    by_type = [
        {"type": row["alert_type"], "label": label_for(row["alert_type"]),
         "count": int(row["c"])}
        for row in alerts.counts_by_type()
    ]
    return {
        "by_severity": alerts.counts_by_severity(),
        "by_type": by_type[:8],
    }


def _serialise_alert(row) -> dict:
    """Only the fields the dashboard needs - never the raw row."""
    return {
        "id": row["id"],
        "type": row["alert_type"],
        "label": label_for(row["alert_type"]),
        "username": row["username"] or "-",
        "ip_address": row["ip_address"] or "-",
        "severity": row["severity"],
        "status": row["status"],
        # Pre-formatted local time so the browser never has to parse UTC.
        "time_local": database.from_db_time(row["timestamp"]).astimezone().strftime("%d %b %H:%M"),
    }


# ---------------------------------------------------------------------------
# Page
# ---------------------------------------------------------------------------
@bp.route("/dashboard")
def index():
    return render_template(
        "dashboard.html",
        stats=get_stats(),
        recent_alerts=alerts.recent_alerts(6),
        recent_logs=monitoring.recent_logs(8),
        alert_labels=ALERT_LABELS,
    )


# ---------------------------------------------------------------------------
# JSON API used by static/js/dashboard.js
# ---------------------------------------------------------------------------
@bp.route("/api/dashboard/stats")
def api_stats():
    return jsonify(get_stats())


@bp.route("/api/dashboard/activity")
def api_activity():
    return jsonify(hourly_activity(24))


@bp.route("/api/dashboard/alerts")
def api_alerts():
    data = alert_distribution()
    data["recent"] = [_serialise_alert(row) for row in alerts.recent_alerts(6)]
    return jsonify(data)
