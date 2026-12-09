"""
modules/detection.py
====================
The rule engine. **This is rule-based detection, not AI or machine learning.**
Every decision below is an explicit threshold you can read, explain and tune
in config.py / .env.

Rules implemented (see README for the full table):

  R1 brute_force        High    >= MAX_ATTEMPTS failures from one IP inside
                                WINDOW seconds  -> also blocks the IP
  R2 rapid_failure_burst Medium >= BURST_ATTEMPTS failures inside the wider
                                BURST_WINDOW (catches slow guessing)
  R3 username_spray     High    one IP failed against many different usernames
  R4 repeated_failures  Low     several failures against the same account
  R5 repeat_offender    Medium  this IP has already produced several alerts
  R6 unusual_hours      Low     successful login outside business hours

Each rule is evaluated independently; the caller gets back a list of the
alerts that were actually created.
"""

from __future__ import annotations

import logging
from datetime import datetime

from flask import current_app

import database
from modules import alerts, monitoring

log = logging.getLogger(__name__)

#: Human-friendly names for the UI.
ALERT_LABELS = {
    alerts.ALERT_BRUTE_FORCE: "Brute-force attack",
    alerts.ALERT_BURST: "Rapid failure burst",
    alerts.ALERT_SPRAY: "Username spraying",
    alerts.ALERT_REPEAT: "Repeated failures on one account",
    alerts.ALERT_REPEAT_OFFENDER: "Repeat offender IP",
    alerts.ALERT_UNUSUAL_HOURS: "Unusual-hours login",
}


def label_for(alert_type: str) -> str:
    return ALERT_LABELS.get(alert_type, (alert_type or "").replace("_", " ").title())


def human_duration(seconds: int) -> str:
    """'20 second(s)' / '5 minute(s)' / '2 minute(s) 30 second(s)'."""
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds} second(s)"
    minutes, rest = divmod(seconds, 60)
    if rest == 0:
        return f"{minutes} minute(s)"
    return f"{minutes} minute(s) {rest} second(s)"


def _record_created(created: list, alert_id: int | None, alert_type: str,
                    severity: str, description: str) -> None:
    if alert_id:
        created.append(
            {
                "id": alert_id,
                "alert_type": alert_type,
                "severity": severity,
                "description": description,
            }
        )
        # Only non-sensitive fields are logged: no passwords, no tokens.
        log.info("Alert %s created: %s (%s)", alert_id, alert_type, severity)


# ---------------------------------------------------------------------------
# Failure rules
# ---------------------------------------------------------------------------
def evaluate_failed_login(username: str, ip_address: str,
                          now: datetime | None = None) -> list[dict]:
    """Run every failure rule. Returns the alerts that were created."""
    now = now or database.utc_now()
    cfg = current_app.config
    created: list[dict] = []

    username = (username or "unknown").strip().lower()[:64]

    # Counted BEFORE this round of alerts, so a single attack does not count
    # its own new alerts towards the "repeat offender" rule.
    prior_alerts = alerts.count_alerts_for_ip(
        ip_address, cfg["ALERT_REPEAT_OFFENDER_WINDOW_SECONDS"], now
    )

    window = int(cfg["BRUTE_FORCE_WINDOW_SECONDS"])
    failures_in_window = monitoring.count_recent_failures(ip_address, window, now)

    # ---------------- R1: brute force + temporary block ----------------
    max_attempts = int(cfg["BRUTE_FORCE_MAX_ATTEMPTS"])
    if failures_in_window >= max_attempts:
        block_seconds = int(cfg["BRUTE_FORCE_BLOCK_SECONDS"])
        description = (
            f"{failures_in_window} failed login attempts from this IP within "
            f"{window} seconds (threshold {max_attempts}). "
            f"IP blocked for {human_duration(block_seconds)}."
        )
        alert_id = alerts.create_alert_once(
            alerts.ALERT_BRUTE_FORCE, username, ip_address,
            alerts.SEVERITY_HIGH, description, now,
        )
        _record_created(created, alert_id, alerts.ALERT_BRUTE_FORCE,
                        alerts.SEVERITY_HIGH, description)
        # Block even if the alert was suppressed by the cooldown: the block is
        # the part that actually stops the attack. block_ip() is idempotent.
        monitoring.block_ip(ip_address, block_seconds, reason=description, now=now)

    # ---------------- R2: many failures in a short time ----------------
    burst_window = int(cfg["ALERT_BURST_WINDOW_SECONDS"])
    burst_attempts = int(cfg["ALERT_BURST_ATTEMPTS"])
    burst_failures = monitoring.count_recent_failures(ip_address, burst_window, now)
    if burst_failures >= burst_attempts:
        description = (
            f"{burst_failures} failed attempts from this IP within "
            f"{burst_window} seconds (burst threshold {burst_attempts})."
        )
        alert_id = alerts.create_alert_once(
            alerts.ALERT_BURST, username, ip_address,
            alerts.SEVERITY_MEDIUM, description, now,
        )
        _record_created(created, alert_id, alerts.ALERT_BURST,
                        alerts.SEVERITY_MEDIUM, description)

    # ---------------- R3: one IP, many different usernames ----------------
    spray_threshold = int(cfg["ANOMALY_DISTINCT_USERNAME_THRESHOLD"])
    distinct_users = monitoring.count_distinct_usernames(ip_address, burst_window, now)
    if distinct_users >= spray_threshold:
        description = (
            f"This IP failed against {distinct_users} different usernames "
            f"within {burst_window} seconds (threshold {spray_threshold}). "
            "Consistent with username spraying/enumeration."
        )
        alert_id = alerts.create_alert_once(
            alerts.ALERT_SPRAY, username, ip_address,
            alerts.SEVERITY_HIGH, description, now,
        )
        _record_created(created, alert_id, alerts.ALERT_SPRAY,
                        alerts.SEVERITY_HIGH, description)

    # ---------------- R4: repeated failures on the same account ----------
    repeat_threshold = int(cfg["ALERT_REPEAT_ATTEMPTS"])
    same_account = monitoring.count_failures_for_username(username, ip_address, window, now)
    if same_account >= repeat_threshold:
        description = (
            f"{same_account} failed attempts against username '{username}' from "
            f"this IP within {window} seconds (threshold {repeat_threshold})."
        )
        alert_id = alerts.create_alert_once(
            alerts.ALERT_REPEAT, username, ip_address,
            alerts.SEVERITY_LOW, description, now,
        )
        _record_created(created, alert_id, alerts.ALERT_REPEAT,
                        alerts.SEVERITY_LOW, description)

    # ---------------- R5: repeat offender IP ----------------------------
    offender_threshold = int(cfg["ALERT_REPEAT_OFFENDER_COUNT"])
    if prior_alerts >= offender_threshold:
        description = (
            f"This IP already produced {prior_alerts} security alerts in the "
            f"last {int(cfg['ALERT_REPEAT_OFFENDER_WINDOW_SECONDS']) // 3600} hour(s)."
        )
        alert_id = alerts.create_alert_once(
            alerts.ALERT_REPEAT_OFFENDER, username, ip_address,
            alerts.SEVERITY_MEDIUM, description, now,
        )
        _record_created(created, alert_id, alerts.ALERT_REPEAT_OFFENDER,
                        alerts.SEVERITY_MEDIUM, description)

    return created


# ---------------------------------------------------------------------------
# Success rules
# ---------------------------------------------------------------------------
def is_unusual_hour(moment: datetime) -> bool:
    """True when the LOCAL hour is outside the configured business hours."""
    start = int(current_app.config["ANOMALY_BUSINESS_START_HOUR"])
    end = int(current_app.config["ANOMALY_BUSINESS_END_HOUR"])
    local_hour = moment.astimezone().hour      # UTC -> machine's local time
    if start <= end:
        return local_hour < start or local_hour >= end
    # Overnight window, e.g. 22 -> 6
    return end <= local_hour < start


def evaluate_successful_login(username: str, ip_address: str,
                              now: datetime | None = None) -> list[dict]:
    """Rules that only make sense after a successful authentication."""
    now = now or database.utc_now()
    created: list[dict] = []

    if is_unusual_hour(now):
        local_time = now.astimezone().strftime("%H:%M")
        description = (
            f"Successful login at {local_time} local time, outside the "
            f"configured business hours "
            f"({current_app.config['ANOMALY_BUSINESS_START_HOUR']}:00-"
            f"{current_app.config['ANOMALY_BUSINESS_END_HOUR']}:00)."
        )
        alert_id = alerts.create_alert_once(
            alerts.ALERT_UNUSUAL_HOURS, username, ip_address,
            alerts.SEVERITY_LOW, description, now,
        )
        _record_created(created, alert_id, alerts.ALERT_UNUSUAL_HOURS,
                        alerts.SEVERITY_LOW, description)

    return created
