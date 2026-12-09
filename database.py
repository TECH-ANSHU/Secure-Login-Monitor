"""
database.py
===========
Everything that touches SQLite lives here: the schema, connections, and the
small set of helper functions the rest of the app calls.

Two rules this file enforces:
  1. Every query uses "?" placeholders (parameterized), so user input can
     never be treated as SQL code (SQL-injection prevention).
  2. Timestamps are always stored in UTC, in the sortable format
     "YYYY-MM-DD HH:MM:SS". Conversion to local time happens only when
     displaying.
"""

from __future__ import annotations

import os
import sqlite3
from datetime import datetime, timezone

from flask import current_app, g

# ---------------------------------------------------------------------------
# Time helpers
# ---------------------------------------------------------------------------
DB_TIME_FORMAT = "%Y-%m-%d %H:%M:%S"


def utc_now() -> datetime:
    """Current time as a timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


def to_db_time(value: datetime | None = None) -> str:
    """Convert a datetime to the text format stored in SQLite."""
    value = value or utc_now()
    return value.astimezone(timezone.utc).strftime(DB_TIME_FORMAT)


def from_db_time(text: str) -> datetime:
    """Parse a stored timestamp back into an aware UTC datetime."""
    return datetime.strptime(text, DB_TIME_FORMAT).replace(tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------
# IF NOT EXISTS makes init_db() safe to call on every start.
SCHEMA_SQL = """
-- Registered users. password_hash holds a bcrypt string, never a password.
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL UNIQUE,
    email         TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,
    role          TEXT    NOT NULL DEFAULT 'user'
                  CHECK (role IN ('user', 'admin')),
    created_at    TEXT    NOT NULL
);

-- One row per login attempt, successful or not.
CREATE TABLE IF NOT EXISTS login_logs (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    username       TEXT NOT NULL,
    ip_address     TEXT NOT NULL,
    timestamp      TEXT NOT NULL,
    status         TEXT NOT NULL CHECK (status IN ('success', 'failed')),
    failure_reason TEXT
);

-- Alerts raised by the rule-based detectors.
CREATE TABLE IF NOT EXISTS security_alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_type  TEXT NOT NULL,
    username    TEXT,
    ip_address  TEXT,
    severity    TEXT NOT NULL CHECK (severity IN ('Low', 'Medium', 'High')),
    description TEXT,
    timestamp   TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'Open'
                CHECK (status IN ('Open', 'Resolved'))
);

-- Temporarily blocked source IPs. expires_at makes the block self-healing,
-- so a legitimate user is never locked out permanently.
CREATE TABLE IF NOT EXISTS blocked_ips (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address TEXT NOT NULL,
    blocked_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    reason     TEXT
);

-- Indexes: the dashboard filters by these columns on every refresh.
CREATE INDEX IF NOT EXISTS idx_users_role            ON users(role);
CREATE INDEX IF NOT EXISTS idx_logs_time             ON login_logs(timestamp);
CREATE INDEX IF NOT EXISTS idx_logs_ip_time          ON login_logs(ip_address, timestamp);
CREATE INDEX IF NOT EXISTS idx_logs_user_time        ON login_logs(username, timestamp);
CREATE INDEX IF NOT EXISTS idx_logs_status           ON login_logs(status);
CREATE INDEX IF NOT EXISTS idx_alerts_time           ON security_alerts(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_status         ON security_alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_ip             ON security_alerts(ip_address);
CREATE INDEX IF NOT EXISTS idx_blocked_ip            ON blocked_ips(ip_address);
CREATE INDEX IF NOT EXISTS idx_blocked_expires       ON blocked_ips(expires_at);
"""


# ---------------------------------------------------------------------------
# Connections
# ---------------------------------------------------------------------------
def connect(db_path: str) -> sqlite3.Connection:
    """Open a tuned SQLite connection. Used by the app and by scripts."""
    parent = os.path.dirname(os.path.abspath(db_path))
    os.makedirs(parent, exist_ok=True)

    conn = sqlite3.connect(db_path, timeout=10)
    conn.row_factory = sqlite3.Row          # rows behave like dicts
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")   # better concurrent reads
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn


def init_db(db_path: str) -> None:
    """Create every table and index if they do not exist yet."""
    conn = connect(db_path)
    try:
        conn.executescript(SCHEMA_SQL)
        conn.commit()
    finally:
        conn.close()


def init_app(app) -> None:
    """Called once from create_app(): prepare the DB and the teardown hook."""
    db_path = app.config["DATABASE_PATH"]
    init_db(db_path)
    app.teardown_appcontext(close_db)


def get_db() -> sqlite3.Connection:
    """One connection per request, cached on Flask's ``g`` object."""
    if "db" not in g:
        g.db = connect(current_app.config["DATABASE_PATH"])
    return g.db


def close_db(_exception=None) -> None:
    """Close the request-scoped connection (registered as teardown)."""
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


# ---------------------------------------------------------------------------
# Query helpers (always parameterized)
# ---------------------------------------------------------------------------
def query_one(sql: str, params: tuple = ()):
    """Fetch a single row (or None)."""
    return get_db().execute(sql, params).fetchone()


def query_all(sql: str, params: tuple = ()) -> list:
    """Fetch all matching rows."""
    return get_db().execute(sql, params).fetchall()


def execute(sql: str, params: tuple = ()) -> int:
    """Run INSERT/UPDATE/DELETE, commit, and return a useful number.

    For INSERT the id of the new row is returned; for UPDATE/DELETE the number
    of affected rows. (sqlite3's ``lastrowid`` is *not* reliable after an
    UPDATE, which is why the statement type is checked explicitly.)
    """
    conn = get_db()
    cursor = conn.execute(sql, params)
    conn.commit()
    if sql.lstrip()[:6].upper() == "INSERT":
        return cursor.lastrowid
    return cursor.rowcount


# ---------------------------------------------------------------------------
# User data access
# ---------------------------------------------------------------------------
def create_user(conn: sqlite3.Connection, username: str, email: str,
                password_hash: str, role: str = "user") -> int:
    """Insert a new user and return its id. Caller commits."""
    cursor = conn.execute(
        "INSERT INTO users (username, email, password_hash, role, created_at)"
        " VALUES (?, ?, ?, ?, ?)",
        (username, email, password_hash, role, to_db_time()),
    )
    return cursor.lastrowid


def find_user_by_username(conn: sqlite3.Connection, username: str):
    """Case-insensitive lookup by username."""
    return conn.execute(
        "SELECT * FROM users WHERE username = ? COLLATE NOCASE", (username,)
    ).fetchone()


def find_user_by_email(conn: sqlite3.Connection, email: str):
    """Case-insensitive lookup by email."""
    return conn.execute(
        "SELECT * FROM users WHERE email = ? COLLATE NOCASE", (email,)
    ).fetchone()


def find_user_by_id(conn: sqlite3.Connection, user_id: int):
    return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def username_exists(conn: sqlite3.Connection, username: str) -> bool:
    return find_user_by_username(conn, username) is not None


def email_exists(conn: sqlite3.Connection, email: str) -> bool:
    return find_user_by_email(conn, email) is not None


def count_users(conn: sqlite3.Connection) -> int:
    return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
