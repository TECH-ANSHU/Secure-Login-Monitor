"""
tests/test_pages.py
===================
Tests for the admin pages, their JSON APIs and their POST actions:

  * role-based access control (admin 200, normal user 403, anonymous redirect)
  * every page renders
  * the dashboard APIs return the expected JSON shape and no secrets
  * log filters and pagination
  * resolve alert, unblock IP, manual block
  * role change and user deletion guard rails
"""

from __future__ import annotations

import pytest

import database
from modules import alerts, monitoring

ADMIN_PAGES = ["/dashboard", "/logs", "/alerts", "/blocked-ips", "/users"]
ADMIN_APIS = [
    "/api/dashboard/stats",
    "/api/dashboard/activity",
    "/api/dashboard/alerts",
]


# ---------------------------------------------------------------------------
# Access control
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("path", ADMIN_PAGES)
def test_admin_can_open_every_page(admin_client, path):
    response = admin_client.get(path)
    assert response.status_code == 200


@pytest.mark.parametrize("path", ADMIN_APIS)
def test_admin_can_call_every_api(admin_client, path):
    response = admin_client.get(path)
    assert response.status_code == 200
    assert response.is_json


@pytest.mark.parametrize("path", ADMIN_PAGES + ADMIN_APIS)
def test_normal_user_gets_403(client, create_user, path):
    create_user(username="student", password="StrongPass1!", role="user")
    client.post("/login", data={"username": "student", "password": "StrongPass1!"})
    assert client.get(path).status_code == 403


@pytest.mark.parametrize("path", ADMIN_PAGES)
def test_anonymous_is_redirected_to_login(client, path):
    response = client.get(path)
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


# ---------------------------------------------------------------------------
# Dashboard APIs
# ---------------------------------------------------------------------------
def test_stats_api_shape(admin_client):
    data = admin_client.get("/api/dashboard/stats").get_json()
    for key in ("users", "attempts", "successes", "failures",
                "brute_force_detections", "blocked_ips", "open_alerts", "total_alerts"):
        assert key in data
    assert data["users"] >= 1


def test_activity_api_returns_24_buckets(admin_client):
    data = admin_client.get("/api/dashboard/activity").get_json()
    assert len(data["labels"]) == 24
    assert len(data["success"]) == 24
    assert len(data["failed"]) == 24


def test_alert_api_never_leaks_secrets(admin_client, create_user):
    create_user(username="student", password="StrongPass1!")
    body = admin_client.get("/api/dashboard/alerts").get_data(as_text=True)
    assert "password_hash" not in body
    assert "StrongPass1!" not in body


# ---------------------------------------------------------------------------
# Login logs: filters + pagination
# ---------------------------------------------------------------------------
def test_logs_page_paginates(admin_client, app):
    with app.app_context():
        # The admin fixture already logged in once, so measure the baseline.
        baseline = database.query_one("SELECT COUNT(*) AS c FROM login_logs")["c"]
        for index in range(30):
            monitoring.record_attempt(f"user{index}", "198.51.100.5", "failed", "invalid_password")

    first = admin_client.get("/logs").get_data(as_text=True)
    assert f"{baseline + 30} attempts found" in first
    assert "Page 1 of" in first
    assert first.count('<td class="mono">198.51.100.5</td>') == 25

    second = admin_client.get("/logs?page=2").get_data(as_text=True)
    assert second.count('<td class="mono">198.51.100.5</td>') == 5


def test_logs_filter_by_status(admin_client, app):
    with app.app_context():
        monitoring.record_attempt("good", "198.51.100.9", "success", None)
        monitoring.record_attempt("bad", "198.51.100.9", "failed", "invalid_password")

    failed_only = admin_client.get("/logs?status=failed").get_data(as_text=True)
    assert "bad" in failed_only
    assert "1 attempt found" in failed_only


def test_logs_filter_by_username(admin_client, app):
    with app.app_context():
        monitoring.record_attempt("alpha", "198.51.100.10", "failed", "invalid_password")
        monitoring.record_attempt("beta", "198.51.100.10", "failed", "invalid_password")

    page = admin_client.get("/logs?username=alpha").get_data(as_text=True)
    assert "1 attempt found" in page
    assert "beta" not in page


def test_logs_future_date_range_is_empty(admin_client):
    page = admin_client.get("/logs?date_from=2999-01-01&date_to=2999-01-02").get_data(as_text=True)
    assert "0 attempts found" in page


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------
def test_resolve_alert(admin_client, app):
    with app.app_context():
        alert_id = alerts.create_alert(
            alerts.ALERT_SPRAY, "student", "203.0.113.50", "High", "test alert"
        )

    response = admin_client.post(f"/alerts/{alert_id}/resolve")
    assert response.status_code == 302

    with app.app_context():
        assert alerts.get_alert(alert_id)["status"] == "Resolved"


def test_resolving_unknown_alert_is_404(admin_client):
    assert admin_client.post("/alerts/99999/resolve").status_code == 404


# ---------------------------------------------------------------------------
# Blocked IPs
# ---------------------------------------------------------------------------
def test_manual_block_then_unblock(admin_client, app):
    response = admin_client.post(
        "/blocked-ips/block", data={"ip_address": "203.0.113.77", "minutes": "10"}
    )
    assert response.status_code == 302

    with app.app_context():
        assert monitoring.is_blocked("203.0.113.77") is True
        block_id = database.query_one(
            "SELECT id FROM blocked_ips WHERE ip_address = ?", ("203.0.113.77",)
        )["id"]

    response = admin_client.post(f"/blocked-ips/{block_id}/unblock")
    assert response.status_code == 302

    with app.app_context():
        assert monitoring.is_blocked("203.0.113.77") is False


def test_manual_block_rejects_invalid_ip(admin_client, app):
    response = admin_client.post(
        "/blocked-ips/block",
        data={"ip_address": "not-an-ip", "minutes": "5"},
        follow_redirects=True,
    )
    assert "Enter a valid IPv4 or IPv6 address" in response.get_data(as_text=True)

    with app.app_context():
        assert database.query_one("SELECT COUNT(*) AS c FROM blocked_ips")["c"] == 0


# ---------------------------------------------------------------------------
# User management
# ---------------------------------------------------------------------------
def test_promote_user_to_admin(admin_client, create_user, app):
    user = create_user(username="student", password="StrongPass1!")
    response = admin_client.post(f"/users/{user['id']}/role")
    assert response.status_code == 302

    with app.app_context():
        row = database.find_user_by_username(database.get_db(), "student")
        assert row["role"] == "admin"


def test_cannot_change_own_role(admin_client, admin_user, app):
    response = admin_client.post(
        f"/users/{admin_user['id']}/role", follow_redirects=True
    )
    assert "cannot change your own role" in response.get_data(as_text=True)

    with app.app_context():
        row = database.find_user_by_id(database.get_db(), admin_user["id"])
        assert row["role"] == "admin"


def test_cannot_delete_own_account(admin_client, admin_user):
    response = admin_client.post(
        f"/users/{admin_user['id']}/delete", follow_redirects=True
    )
    assert "cannot delete your own account" in response.get_data(as_text=True)


def test_delete_other_user_keeps_their_logs(admin_client, create_user, app):
    user = create_user(username="student", password="StrongPass1!")
    with app.app_context():
        monitoring.record_attempt("student", "198.51.100.20", "failed", "invalid_password")

    response = admin_client.post(f"/users/{user['id']}/delete")
    assert response.status_code == 302

    with app.app_context():
        conn = database.get_db()
        assert database.find_user_by_username(conn, "student") is None
        remaining = conn.execute(
            "SELECT COUNT(*) FROM login_logs WHERE username = 'student'"
        ).fetchone()[0]
        assert remaining == 1, "the audit trail must survive user deletion"
