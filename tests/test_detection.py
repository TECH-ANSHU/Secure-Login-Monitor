"""
tests/test_detection.py
=======================
Proves the rule engine behaves exactly as specified, including the awkward
edge cases:

  * 4 failures do not block, the 5th does
  * an attempt just OUTSIDE the window is not counted
  * a successful login resets the failure counter
  * the block expires by itself
  * each anomaly rule (spray, burst, repeat, repeat-offender, unusual hours)
    raises the right alert with the right severity
  * the alert cooldown stops duplicate rows during one attack
  * a blocked IP gets HTTP 429 even with the correct password
  * the login attempt is still written to the audit log
"""

from __future__ import annotations

from datetime import timedelta

import pytest

import database
from modules import alerts, detection, monitoring

IP = "203.0.113.7"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def add_failures(count, username="student", ip=IP, now=None, reason="invalid_password"):
    for _ in range(count):
        monitoring.record_attempt(username, ip, "failed", reason, now=now)


def add_success(username="student", ip=IP, now=None):
    monitoring.record_attempt(username, ip, "success", None, now=now)


def alerts_of_type(created, alert_type):
    return [item for item in created if item["alert_type"] == alert_type]


# ---------------------------------------------------------------------------
# R1 - brute force threshold
# ---------------------------------------------------------------------------
def test_four_failures_do_not_block(app):
    with app.app_context():
        now = database.utc_now()
        add_failures(4, now=now)
        created = detection.evaluate_failed_login("student", IP, now=now)

        assert monitoring.is_blocked(IP, now) is False
        assert alerts_of_type(created, alerts.ALERT_BRUTE_FORCE) == []


def test_fifth_failure_blocks_ip_and_creates_high_alert(app):
    with app.app_context():
        now = database.utc_now()
        add_failures(5, now=now)
        created = detection.evaluate_failed_login("student", IP, now=now)

        block = monitoring.active_block(IP, now)
        assert block is not None, "5 failures in the window must block the IP"
        # Default block duration is 5 minutes.
        expires = database.from_db_time(block["expires_at"])
        delta = (expires - now).total_seconds()
        assert 295 <= delta <= 305, f"block should last ~300s, got {delta}"

        brute = alerts_of_type(created, alerts.ALERT_BRUTE_FORCE)
        assert len(brute) == 1
        row = alerts.get_alert(brute[0]["id"])
        assert row["severity"] == "High"
        assert row["status"] == "Open"
        assert row["ip_address"] == IP
        assert row["username"] == "student"


def test_attempt_just_outside_window_is_ignored(app):
    with app.app_context():
        now = database.utc_now()
        # 4 old failures (61s ago: outside the 60s window) + 1 fresh one.
        add_failures(4, now=now - timedelta(seconds=61))
        add_failures(1, now=now)

        assert monitoring.count_recent_failures(IP, 60, now) == 1
        detection.evaluate_failed_login("student", IP, now=now)
        assert monitoring.is_blocked(IP, now) is False


def test_attempt_just_inside_window_is_counted(app):
    with app.app_context():
        now = database.utc_now()
        add_failures(1, now=now - timedelta(seconds=59))
        assert monitoring.count_recent_failures(IP, 60, now) == 1


def test_successful_login_resets_failure_counter(app):
    with app.app_context():
        now = database.utc_now()
        add_failures(4, now=now - timedelta(seconds=30))
        add_success(now=now - timedelta(seconds=20))
        add_failures(4, now=now)

        # Only the 4 failures AFTER the success count, so no block yet.
        assert monitoring.count_recent_failures(IP, 60, now) == 4
        detection.evaluate_failed_login("student", IP, now=now)
        assert monitoring.is_blocked(IP, now) is False

        # One more failure after the success tips it over the threshold.
        add_failures(1, now=now)
        assert monitoring.count_recent_failures(IP, 60, now) == 5


def test_block_expires_automatically(app):
    with app.app_context():
        now = database.utc_now()
        add_failures(5, now=now)
        detection.evaluate_failed_login("student", IP, now=now)
        assert monitoring.is_blocked(IP, now) is True

        # Still blocked one second before expiry...
        assert monitoring.is_blocked(IP, now + timedelta(seconds=299)) is True
        # ...and free again after it, with no admin action.
        assert monitoring.is_blocked(IP, now + timedelta(seconds=301)) is False
        assert monitoring.active_blocks(now + timedelta(seconds=301)) == []


def test_block_is_not_duplicated_by_repeated_detection(app):
    with app.app_context():
        now = database.utc_now()
        add_failures(5, now=now)
        detection.evaluate_failed_login("student", IP, now=now)
        detection.evaluate_failed_login("student", IP, now=now)

        rows = database.query_all("SELECT * FROM blocked_ips WHERE ip_address = ?", (IP,))
        assert len(rows) == 1


def test_alert_cooldown_suppresses_duplicates(app):
    with app.app_context():
        now = database.utc_now()
        add_failures(5, now=now)
        first = detection.evaluate_failed_login("student", IP, now=now)
        assert alerts_of_type(first, alerts.ALERT_BRUTE_FORCE)

        # Same attack, a few seconds later: no second identical alert.
        second = detection.evaluate_failed_login("student", IP, now=now + timedelta(seconds=5))
        assert alerts_of_type(second, alerts.ALERT_BRUTE_FORCE) == []

        count = database.query_one(
            "SELECT COUNT(*) AS c FROM security_alerts WHERE alert_type = ?",
            (alerts.ALERT_BRUTE_FORCE,),
        )["c"]
        assert count == 1


# ---------------------------------------------------------------------------
# R2 / R3 / R4 / R5 - anomaly rules
# ---------------------------------------------------------------------------
def test_username_spraying_creates_high_alert(app):
    with app.app_context():
        now = database.utc_now()
        for index in range(5):
            add_failures(1, username=f"user{index}", now=now)
        created = detection.evaluate_failed_login("user4", IP, now=now)

        spray = alerts_of_type(created, alerts.ALERT_SPRAY)
        assert len(spray) == 1
        assert spray[0]["severity"] == "High"


def test_rapid_burst_creates_medium_alert(app):
    with app.app_context():
        now = database.utc_now()
        # 10 failures spread over 4 minutes: outside the 60s brute-force
        # window but inside the 300s burst window.
        for index in range(10):
            add_failures(1, username="student", now=now - timedelta(seconds=index * 20))
        created = detection.evaluate_failed_login("student", IP, now=now)

        burst = alerts_of_type(created, alerts.ALERT_BURST)
        assert len(burst) == 1
        assert burst[0]["severity"] == "Medium"


def test_repeated_failures_on_one_account_is_low(app):
    with app.app_context():
        now = database.utc_now()
        add_failures(3, username="student", now=now)
        created = detection.evaluate_failed_login("student", IP, now=now)

        repeat = alerts_of_type(created, alerts.ALERT_REPEAT)
        assert len(repeat) == 1
        assert repeat[0]["severity"] == "Low"


def test_repeat_offender_rule(app):
    with app.app_context():
        now = database.utc_now()
        # Three earlier alerts from the same IP (different rule, older time).
        for index in range(3):
            alerts.create_alert(
                alerts.ALERT_SPRAY, "someone", IP, "High", "earlier incident",
                now=now - timedelta(hours=2 + index),
            )
        add_failures(3, username="student", now=now)
        created = detection.evaluate_failed_login("student", IP, now=now)

        offender = alerts_of_type(created, alerts.ALERT_REPEAT_OFFENDER)
        assert len(offender) == 1
        assert offender[0]["severity"] == "Medium"


# ---------------------------------------------------------------------------
# R6 - unusual hours
# ---------------------------------------------------------------------------
def test_unusual_hour_login_creates_low_alert(app):
    with app.app_context():
        local_3am = database.utc_now().astimezone().replace(hour=3, minute=0, second=0)
        created = detection.evaluate_successful_login("student", IP, now=local_3am)

        unusual = alerts_of_type(created, alerts.ALERT_UNUSUAL_HOURS)
        assert len(unusual) == 1
        assert unusual[0]["severity"] == "Low"


def test_business_hour_login_creates_no_alert(app):
    with app.app_context():
        local_noon = database.utc_now().astimezone().replace(hour=12, minute=0, second=0)
        created = detection.evaluate_successful_login("student", IP, now=local_noon)
        assert alerts_of_type(created, alerts.ALERT_UNUSUAL_HOURS) == []


# ---------------------------------------------------------------------------
# Integration with the HTTP login route
# ---------------------------------------------------------------------------
def test_live_login_flow_blocks_after_five_failures(client, create_user, app):
    create_user(username="student", password="StrongPass1!")

    for attempt in range(5):
        response = client.post(
            "/login", data={"username": "student", "password": "WrongPass1!"}
        )
        assert response.status_code == 200, f"attempt {attempt + 1} should not block yet"
        assert "Invalid username or password" in response.get_data(as_text=True)

    with app.app_context():
        assert monitoring.is_blocked("127.0.0.1") is True

    # Even the CORRECT password is refused while the block is active.
    blocked = client.post(
        "/login", data={"username": "student", "password": "StrongPass1!"}
    )
    assert blocked.status_code == 429
    assert blocked.headers.get("Retry-After") is not None
    assert "temporarily blocked" in blocked.get_data(as_text=True)


def test_blocked_attempt_is_audited_with_reason(client, create_user, app):
    create_user(username="student", password="StrongPass1!")
    for _ in range(5):
        client.post("/login", data={"username": "student", "password": "WrongPass1!"})
    client.post("/login", data={"username": "student", "password": "StrongPass1!"})

    with app.app_context():
        row = database.query_one(
            "SELECT * FROM login_logs WHERE failure_reason = ? ORDER BY id DESC LIMIT 1",
            (monitoring.REASON_IP_BLOCKED,),
        )
        assert row is not None
        assert row["status"] == "failed"
        assert row["ip_address"] == "127.0.0.1"


def test_login_allowed_again_after_manual_unblock(client, create_user, app):
    create_user(username="student", password="StrongPass1!")
    for _ in range(5):
        client.post("/login", data={"username": "student", "password": "WrongPass1!"})

    with app.app_context():
        monitoring.unblock_ip("127.0.0.1")
        assert monitoring.is_blocked("127.0.0.1") is False

    response = client.post("/login", data={"username": "student", "password": "StrongPass1!"})
    assert response.status_code == 302, "a freed IP must be able to sign in again"


def test_successful_login_is_logged_without_password(client, create_user, app):
    create_user(username="student", password="StrongPass1!")
    client.post("/login", data={"username": "student", "password": "StrongPass1!"})

    with app.app_context():
        row = database.query_one(
            "SELECT * FROM login_logs ORDER BY id DESC LIMIT 1"
        )
        assert row["status"] == "success"
        assert row["username"] == "student"
        assert row["ip_address"] == "127.0.0.1"
        assert row["failure_reason"] is None
        # The password must never appear anywhere in the audit row.
        assert "StrongPass1!" not in str(dict(row))
