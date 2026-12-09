"""
modules/monitoring.py
=====================
Records every login attempt and keeps track of blocked IP addresses.

Two tables are owned here:
  * login_logs   - one row per attempt (never contains a password)
  * blocked_ips  - temporary blocks with an ``expires_at``, so a block always
                   expires on its own and a legitimate user can never be
                   locked out permanently.

Timestamps are stored as UTC text "YYYY-MM-DD HH:MM:SS". Because that format
sorts alphabetically in the same order it sorts chronologically, SQL string
comparisons ("timestamp >= ?") work as time comparisons.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from flask import current_app, request

import database

# Failure reasons written to login_logs.failure_reason.
REASON_UNKNOWN_USER = "unknown_username"
REASON_BAD_PASSWORD = "invalid_password"
REASON_MISSING_FIELDS = "missing_fields"
REASON_IP_BLOCKED = "ip_blocked"

#: Rows with this reason are audit evidence only: they must not feed the
#: detection counters, otherwise a blocked attacker would keep re-blocking
#: themselves and the counters would never drain.
NON_COUNTING_REASON = REASON_IP_BLOCKED


# ---------------------------------------------------------------------------
# Who is calling?
# ---------------------------------------------------------------------------
def get_client_ip() -> str:
    """Return the caller's IP address.

    ``request.remote_addr`` is the TCP peer address and cannot be spoofed on a
    direct connection, so it is the safe default.

    ``X-Forwarded-For`` is just an HTTP header: any client can send
    "X-Forwarded-For: 1.2.3.4" and pretend to be someone else. It is only
    trusted when TRUST_PROXY_HEADERS=True, i.e. when the app really runs
    behind a reverse proxy we control that overwrites the header.
    """
    if current_app.config.get("TRUST_PROXY_HEADERS"):
        forwarded = request.headers.get("X-Forwarded-For", "")
        if forwarded:
            # Left-most entry is the original client as recorded by the proxy.
            candidate = forwarded.split(",")[0].strip()
            if candidate:
                return candidate[:45]      # IPv6 max length is 45 characters
    return (request.remote_addr or "0.0.0.0")[:45]


# ---------------------------------------------------------------------------
# Recording attempts
# ---------------------------------------------------------------------------
def record_attempt(username: str, ip_address: str, status: str,
                   failure_reason: str | None = None,
                   now: datetime | None = None) -> int:
    """Insert one login attempt. Never pass a password into this function."""
    clean_username = (username or "unknown").strip().lower()[:64]
    return database.execute(
        "INSERT INTO login_logs (username, ip_address, timestamp, status, failure_reason)"
        " VALUES (?, ?, ?, ?, ?)",
        (clean_username, ip_address, database.to_db_time(now), status, failure_reason),
    )


# ---------------------------------------------------------------------------
# Reading attempts (used by the detection rules)
# ---------------------------------------------------------------------------
def last_success_time(ip_address: str) -> str | None:
    """Timestamp of the most recent successful login from this IP, if any."""
    row = database.query_one(
        "SELECT MAX(timestamp) AS last_ok FROM login_logs"
        " WHERE ip_address = ? AND status = 'success'",
        (ip_address,),
    )
    return row["last_ok"] if row and row["last_ok"] else None


def _window_start(window_seconds: int, now: datetime) -> str:
    return database.to_db_time(now - timedelta(seconds=window_seconds))


def count_recent_failures(ip_address: str, window_seconds: int,
                          now: datetime | None = None,
                          reset_on_success: bool = True) -> int:
    """Failed attempts from this IP inside the window.

    If ``reset_on_success`` is true, only failures *after* this IP's last
    successful login are counted, which implements "a successful login clears
    the counter".
    """
    now = now or database.utc_now()
    start = _window_start(window_seconds, now)

    if reset_on_success:
        last_ok = last_success_time(ip_address)
        if last_ok and last_ok > start:
            start = last_ok

    row = database.query_one(
        "SELECT COUNT(*) AS c FROM login_logs"
        " WHERE ip_address = ? AND status = 'failed'"
        "   AND timestamp >= ? AND failure_reason != ?",
        (ip_address, start, NON_COUNTING_REASON),
    )
    return int(row["c"]) if row else 0


def count_failures_for_username(username: str, ip_address: str,
                                window_seconds: int,
                                now: datetime | None = None) -> int:
    """Failed attempts against ONE username from ONE IP inside the window."""
    now = now or database.utc_now()
    row = database.query_one(
        "SELECT COUNT(*) AS c FROM login_logs"
        " WHERE ip_address = ? AND username = ? AND status = 'failed'"
        "   AND timestamp >= ? AND failure_reason != ?",
        (ip_address, (username or "").strip().lower(), _window_start(window_seconds, now),
         NON_COUNTING_REASON),
    )
    return int(row["c"]) if row else 0


def count_distinct_usernames(ip_address: str, window_seconds: int,
                             now: datetime | None = None) -> int:
    """How many different usernames this IP failed against in the window."""
    now = now or database.utc_now()
    row = database.query_one(
        "SELECT COUNT(DISTINCT username) AS c FROM login_logs"
        " WHERE ip_address = ? AND status = 'failed'"
        "   AND timestamp >= ? AND failure_reason != ?",
        (ip_address, _window_start(window_seconds, now), NON_COUNTING_REASON),
    )
    return int(row["c"]) if row else 0


def recent_logs(limit: int = 50) -> list:
    return database.query_all(
        "SELECT * FROM login_logs ORDER BY id DESC LIMIT ?", (limit,)
    )


# ---------------------------------------------------------------------------
# IP blocks (temporary, self-expiring)
# ---------------------------------------------------------------------------
def active_block(ip_address: str, now: datetime | None = None):
    """Return the current active block for this IP, or None if not blocked.

    A block is active only while ``expires_at`` is still in the future, so
    expiry needs no background job: it simply stops matching.
    """
    return database.query_one(
        "SELECT * FROM blocked_ips"
        " WHERE ip_address = ? AND expires_at > ?"
        " ORDER BY expires_at DESC LIMIT 1",
        (ip_address, database.to_db_time(now)),
    )


def is_blocked(ip_address: str, now: datetime | None = None) -> bool:
    return active_block(ip_address, now) is not None


def block_ip(ip_address: str, seconds: int, reason: str,
             now: datetime | None = None) -> int:
    """Block an IP for ``seconds``. Returns the id of the block row.

    If an active block already exists it is reused, so repeated detections do
    not pile up duplicate rows.
    """
    now = now or database.utc_now()
    existing = active_block(ip_address, now)
    if existing is not None:
        return int(existing["id"])

    expires = now + timedelta(seconds=max(1, int(seconds)))
    return database.execute(
        "INSERT INTO blocked_ips (ip_address, blocked_at, expires_at, reason)"
        " VALUES (?, ?, ?, ?)",
        (ip_address, database.to_db_time(now), database.to_db_time(expires), reason),
    )


def unblock_ip(ip_address: str, now: datetime | None = None) -> int:
    """Manually lift a block (admin action). Returns rows affected."""
    return database.execute(
        "DELETE FROM blocked_ips WHERE ip_address = ? AND expires_at > ?",
        (ip_address, database.to_db_time(now)),
    )


def active_blocks(now: datetime | None = None) -> list:
    """All blocks that are still in force, soonest expiry first."""
    return database.query_all(
        "SELECT * FROM blocked_ips WHERE expires_at > ? ORDER BY expires_at ASC",
        (database.to_db_time(now),),
    )


def seconds_until_unblock(block_row, now: datetime | None = None) -> int:
    """Remaining seconds for a block row (0 if already expired)."""
    now = now or database.utc_now()
    expires = database.from_db_time(block_row["expires_at"])
    return max(0, int((expires - now.astimezone(timezone.utc)).total_seconds()))


def prune_expired_blocks(older_than_seconds: int = 86400,
                         now: datetime | None = None) -> int:
    """Optional housekeeping: drop long-expired block rows."""
    now = now or database.utc_now()
    cutoff = database.to_db_time(now - timedelta(seconds=older_than_seconds))
    return database.execute("DELETE FROM blocked_ips WHERE expires_at < ?", (cutoff,))
