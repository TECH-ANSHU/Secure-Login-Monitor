"""
modules/views.py
================
The admin-only pages: Login Logs, Security Alerts, Blocked IPs and User
Management, plus the POST actions attached to them (resolve an alert, unblock
an IP, change a role, delete a user).

The whole blueprint is protected by one ``before_request`` guard, so every
current and future route here is admin-only by default (deny by default is
much safer than remembering a decorator on each route).
"""

from __future__ import annotations

import ipaddress
import math
import re
from datetime import datetime, timedelta

from flask import (Blueprint, abort, flash, redirect, render_template, request,
                   session, url_for)

import database
from modules import alerts as alert_store
from modules import monitoring
from modules.auth import admin_required
from modules.detection import ALERT_LABELS, human_duration

bp = Blueprint("admin", __name__)

PER_PAGE = 25
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


@bp.before_request
@admin_required
def _require_admin():
    """Every page in this blueprint requires an admin session."""


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def _int_arg(name: str, default: int, minimum: int = 1, maximum: int = 100000) -> int:
    """Read an integer query-string value, clamped and never raising."""
    try:
        value = int(request.args.get(name, ""))
    except (TypeError, ValueError):
        return default
    return max(minimum, min(value, maximum))


def _int_arg_from_form(name: str, default: int, minimum: int, maximum: int) -> int:
    """Same idea for POST bodies."""
    try:
        value = int(request.form.get(name, ""))
    except (TypeError, ValueError):
        return default
    return max(minimum, min(value, maximum))


def _utc_bound(local_date: str, end_of_day: bool) -> str | None:
    """Convert a local calendar date from the date picker into a UTC bound.

    The database stores UTC, but the admin picks local dates, so "1 Dec"
    must mean local midnight on 1 Dec, not UTC midnight. The end bound is the
    start of the NEXT local day and is compared with "<".
    """
    if not DATE_RE.match(local_date or ""):
        return None
    try:
        day = datetime.strptime(local_date, "%Y-%m-%d").date()
    except ValueError:
        return None

    local_tz = datetime.now().astimezone().tzinfo
    start = datetime(day.year, day.month, day.day, tzinfo=local_tz)
    if end_of_day:
        start = start + timedelta(days=1)
    return database.to_db_time(start)


# ---------------------------------------------------------------------------
# Login Logs
# ---------------------------------------------------------------------------
def _log_filters() -> dict:
    """Validated filter values from the query string."""
    filters: dict[str, str] = {}

    username = (request.args.get("username") or "").strip()[:64]
    ip_address = (request.args.get("ip_address") or "").strip()[:45]
    status = (request.args.get("status") or "").strip().lower()
    date_from = (request.args.get("date_from") or "").strip()
    date_to = (request.args.get("date_to") or "").strip()

    if username:
        filters["username"] = username
    if ip_address:
        filters["ip_address"] = ip_address
    if status in ("success", "failed"):
        filters["status"] = status
    if DATE_RE.match(date_from):
        filters["date_from"] = date_from
    if DATE_RE.match(date_to):
        filters["date_to"] = date_to
    return filters


def _logs_where(filters: dict) -> tuple[str, list]:
    """Build the WHERE clause with placeholders only (no string concat of input)."""
    where = " WHERE 1 = 1"
    params: list = []

    if "username" in filters:
        where += " AND username LIKE ?"
        params.append(f"%{filters['username']}%")
    if "ip_address" in filters:
        where += " AND ip_address LIKE ?"
        params.append(f"%{filters['ip_address']}%")
    if "status" in filters:
        where += " AND status = ?"
        params.append(filters["status"])
    if "date_from" in filters:
        bound = _utc_bound(filters["date_from"], end_of_day=False)
        if bound:
            where += " AND timestamp >= ?"
            params.append(bound)
    if "date_to" in filters:
        bound = _utc_bound(filters["date_to"], end_of_day=True)
        if bound:
            where += " AND timestamp < ?"
            params.append(bound)

    return where, params


@bp.route("/logs")
def logs():
    filters = _log_filters()
    where, params = _logs_where(filters)

    total = database.query_one(f"SELECT COUNT(*) AS c FROM login_logs{where}", tuple(params))["c"]
    pages = max(1, math.ceil(total / PER_PAGE))
    page = min(_int_arg("page", 1), pages)

    rows = database.query_all(
        f"SELECT * FROM login_logs{where} ORDER BY id DESC LIMIT ? OFFSET ?",
        tuple(params) + (PER_PAGE, (page - 1) * PER_PAGE),
    )

    return render_template(
        "logs.html",
        rows=rows,
        filters=filters,
        page=page,
        pages=pages,
        total=total,
        per_page=PER_PAGE,
    )


# ---------------------------------------------------------------------------
# Security Alerts
# ---------------------------------------------------------------------------
@bp.route("/alerts")
def alerts():
    status = (request.args.get("status") or "").strip()
    severity = (request.args.get("severity") or "").strip()

    where = " WHERE 1 = 1"
    params: list = []
    if status in ("Open", "Resolved"):
        where += " AND status = ?"
        params.append(status)
    if severity in alert_store.SEVERITIES:
        where += " AND severity = ?"
        params.append(severity)

    rows = database.query_all(
        f"SELECT * FROM security_alerts{where} ORDER BY timestamp DESC, id DESC LIMIT 200",
        tuple(params),
    )

    return render_template(
        "alerts.html",
        rows=rows,
        alert_labels=ALERT_LABELS,
        filters={"status": status, "severity": severity},
        severity_counts=alert_store.counts_by_severity(),
        open_count=alert_store.open_alerts_count(),
        resolved_count=alert_store.count_alerts("Resolved"),
    )


@bp.route("/alerts/<int:alert_id>/resolve", methods=["POST"])
def resolve_alert(alert_id):
    alert = alert_store.get_alert(alert_id)
    if alert is None:
        abort(404)

    if alert_store.resolve_alert(alert_id):
        flash(f"Alert #{alert_id} marked as resolved.", "success")
    else:
        flash(f"Alert #{alert_id} was already resolved.", "info")
    return redirect(url_for("admin.alerts"))


# ---------------------------------------------------------------------------
# Blocked / suspicious IPs
# ---------------------------------------------------------------------------
@bp.route("/blocked-ips")
def blocked():
    now = database.utc_now()
    active = monitoring.active_blocks(now)
    blocks = []
    for row in active:
        remaining = monitoring.seconds_until_unblock(row, now)
        blocks.append(
            {"row": row, "remaining": remaining, "remaining_label": human_duration(remaining)}
        )

    history = database.query_all(
        "SELECT * FROM blocked_ips WHERE expires_at <= ? ORDER BY expires_at DESC LIMIT 10",
        (database.to_db_time(now),),
    )

    suspicious = database.query_all(
        "SELECT ip_address, COUNT(*) AS failures,"
        "       COUNT(DISTINCT username) AS usernames,"
        "       MAX(timestamp) AS last_seen"
        "  FROM login_logs"
        " WHERE status = 'failed' AND failure_reason != ? AND timestamp >= ?"
        " GROUP BY ip_address"
        " ORDER BY failures DESC LIMIT 10",
        (monitoring.NON_COUNTING_REASON, database.to_db_time(now - timedelta(hours=24))),
    )

    return render_template(
        "blocked_ips.html",
        blocks=blocks,
        history=history,
        suspicious=suspicious,
    )


@bp.route("/blocked-ips/<int:block_id>/unblock", methods=["POST"])
def unblock(block_id):
    row = database.query_one("SELECT * FROM blocked_ips WHERE id = ?", (block_id,))
    if row is None:
        abort(404)

    removed = monitoring.unblock_ip(row["ip_address"])
    if removed:
        flash(f"{row['ip_address']} was unblocked.", "success")
    else:
        flash(f"{row['ip_address']} was no longer blocked.", "info")
    return redirect(url_for("admin.blocked"))


@bp.route("/blocked-ips/block", methods=["POST"])
def manual_block():
    raw_ip = (request.form.get("ip_address") or "").strip()
    minutes = _int_arg_from_form("minutes", default=15, minimum=1, maximum=1440)

    try:
        ip_address = str(ipaddress.ip_address(raw_ip))
    except ValueError:
        flash("Enter a valid IPv4 or IPv6 address.", "error")
        return redirect(url_for("admin.blocked"))

    if monitoring.is_blocked(ip_address):
        flash(f"{ip_address} is already blocked.", "info")
        return redirect(url_for("admin.blocked"))

    reason = f"Manual block by {session.get('username', 'admin')} for {minutes} minute(s)."
    monitoring.block_ip(ip_address, minutes * 60, reason=reason)
    flash(f"{ip_address} blocked for {minutes} minute(s).", "success")
    return redirect(url_for("admin.blocked"))


# ---------------------------------------------------------------------------
# User Management
# ---------------------------------------------------------------------------
@bp.route("/users")
def users():
    rows = database.query_all("SELECT * FROM users ORDER BY id ASC")
    admin_count = database.query_one(
        "SELECT COUNT(*) AS c FROM users WHERE role = 'admin'"
    )["c"]
    return render_template(
        "users.html",
        rows=rows,
        admin_count=admin_count,
        current_user_id=session.get("user_id"),
    )


@bp.route("/users/<int:user_id>/role", methods=["POST"])
def change_role(user_id):
    target = database.query_one("SELECT * FROM users WHERE id = ?", (user_id,))
    if target is None:
        abort(404)

    if target["id"] == session.get("user_id"):
        flash("You cannot change your own role.", "error")
        return redirect(url_for("admin.users"))

    new_role = "admin" if target["role"] == "user" else "user"

    # Never remove the last administrator.
    if new_role == "user":
        admin_count = database.query_one(
            "SELECT COUNT(*) AS c FROM users WHERE role = 'admin'"
        )["c"]
        if admin_count <= 1:
            flash("At least one administrator must remain.", "error")
            return redirect(url_for("admin.users"))

    database.execute("UPDATE users SET role = ? WHERE id = ?", (new_role, user_id))
    flash(f"{target['username']} is now {new_role}.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/delete", methods=["POST"])
def delete_user(user_id):
    target = database.query_one("SELECT * FROM users WHERE id = ?", (user_id,))
    if target is None:
        abort(404)

    if target["id"] == session.get("user_id"):
        flash("You cannot delete your own account.", "error")
        return redirect(url_for("admin.users"))

    if target["role"] == "admin":
        admin_count = database.query_one(
            "SELECT COUNT(*) AS c FROM users WHERE role = 'admin'"
        )["c"]
        if admin_count <= 1:
            flash("At least one administrator must remain.", "error")
            return redirect(url_for("admin.users"))

    database.execute("DELETE FROM users WHERE id = ?", (user_id,))
    flash(f"User {target['username']} deleted. Their login history was kept.", "success")
    return redirect(url_for("admin.users"))
