"""
tests/test_security.py
======================
Adversarial tests: the app is attacked on purpose, and must stay correct.

Covered here:
  * SQL injection in every input that reaches a query
  * stored XSS through a hostile username / alert description
  * CSRF rejection on every state-changing endpoint
  * session tampering, session fixation, logout invalidation
  * open-redirect attempts via ?next=
  * security headers
  * X-Forwarded-For spoofing (must be ignored unless explicitly trusted)
  * the bcrypt 72-byte limit
"""

from __future__ import annotations

import pytest

import database
from modules import alerts as alert_store
from modules import monitoring


# ---------------------------------------------------------------------------
# SQL injection
# ---------------------------------------------------------------------------
INJECTION_PAYLOADS = [
    "' OR '1'='1",
    "admin'--",
    "'; DROP TABLE users; --",
    "' UNION SELECT * FROM users --",
    '" OR ""="',
]


@pytest.mark.parametrize("payload", INJECTION_PAYLOADS)
def test_login_sql_injection_does_not_bypass(client, create_user, payload):
    create_user(username="student", password="StrongPass1!")
    response = client.post("/login", data={"username": payload, "password": payload})

    assert response.status_code == 200, "must be a normal failed login, not a crash"
    assert "Invalid username or password" in response.get_data(as_text=True)
    with client.session_transaction() as session:
        assert "user_id" not in session


@pytest.mark.parametrize("payload", INJECTION_PAYLOADS)
def test_register_sql_injection_is_rejected(client, app, payload):
    response = client.post(
        "/register",
        data={
            "username": payload,
            "email": "inject@example.local",
            "password": "StrongPass1!",
            "confirm_password": "StrongPass1!",
        },
    )
    assert response.status_code == 200
    with app.app_context():
        assert database.count_users(database.get_db()) == 0


def test_tables_survive_injection_attempts(client, create_user, app):
    create_user(username="student", password="StrongPass1!")
    for payload in INJECTION_PAYLOADS:
        client.post("/login", data={"username": payload, "password": payload})

    with app.app_context():
        conn = database.get_db()
        tables = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        )}
        assert {"users", "login_logs", "security_alerts", "blocked_ips"} <= tables
        assert database.count_users(conn) == 1


def test_logs_filter_injection_returns_no_rows(admin_client, app):
    with app.app_context():
        monitoring.record_attempt("student", "198.51.100.1", "failed", "invalid_password")

    page = admin_client.get("/logs?username=%27%20OR%201%3D1%20--").get_data(as_text=True)
    assert "0 attempts found" in page, "input must be treated as literal text"
    assert "student" not in page


def test_alerts_filter_rejects_unknown_severity(admin_client, app):
    with app.app_context():
        alert_store.create_alert(
            alert_store.ALERT_SPRAY, "u", "203.0.113.1", "High", "injection probe alert"
        )

    # Severity is validated against a whitelist, so the injected value is
    # simply ignored and every alert is still shown (no SQL error, no crash).
    response = admin_client.get("/alerts?severity=High%27%20OR%20%271%27%3D%271")
    body = response.get_data(as_text=True)
    assert response.status_code == 200
    assert "injection probe alert" in body


# ---------------------------------------------------------------------------
# Stored XSS
# ---------------------------------------------------------------------------
XSS_USERNAME = "<script>alert(1)</script>"
XSS_DESCRIPTION = '<img src=x onerror="alert(2)">'


def test_username_xss_is_escaped_in_logs(admin_client, app):
    with app.app_context():
        monitoring.record_attempt(XSS_USERNAME, "198.51.100.66", "failed", "invalid_password")

    body = admin_client.get("/logs").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in body, "raw script tag must never be rendered"
    assert "&lt;script&gt;" in body, "the value should be shown escaped"


def test_alert_description_xss_is_escaped(admin_client, app):
    with app.app_context():
        alert_store.create_alert(
            alert_store.ALERT_SPRAY, "student", "203.0.113.2", "High", XSS_DESCRIPTION
        )

    body = admin_client.get("/alerts").get_data(as_text=True)
    assert "<img src=x onerror=" not in body
    assert "&lt;img" in body


def test_username_xss_is_escaped_on_dashboard(admin_client, app):
    with app.app_context():
        monitoring.record_attempt(XSS_USERNAME, "198.51.100.67", "failed", "invalid_password")

    body = admin_client.get("/dashboard").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in body


# ---------------------------------------------------------------------------
# CSRF
# ---------------------------------------------------------------------------
CSRF_ENDPOINTS = [
    ("/logout", {}),
    ("/alerts/1/resolve", {}),
    ("/blocked-ips/block", {"ip_address": "203.0.113.9", "minutes": "5"}),
    ("/blocked-ips/1/unblock", {}),
    ("/users/1/role", {}),
    ("/users/1/delete", {}),
]


@pytest.mark.parametrize("path, form", CSRF_ENDPOINTS)
def test_csrf_blocks_state_changing_posts(csrf_client, path, form):
    response = csrf_client.post(path, data=form)
    assert response.status_code == 400
    assert "Security check failed" in response.get_data(as_text=True)


def test_csrf_token_is_required_for_login(csrf_client):
    response = csrf_client.post("/login", data={"username": "a", "password": "b"})
    assert response.status_code == 400


# ---------------------------------------------------------------------------
# Sessions
# ---------------------------------------------------------------------------
def test_tampered_session_cookie_is_rejected(client):
    client.set_cookie("session", "this-is-not-a-signed-flask-session")
    response = client.get("/")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_session_cookie_changes_after_login(client, create_user):
    """Session-fixation defence: the pre-login cookie must not survive."""
    create_user(username="student", password="StrongPass1!")

    client.get("/login")
    before = client.get_cookie("session")
    before_value = before.value if before else None

    client.post("/login", data={"username": "student", "password": "StrongPass1!"})
    after = client.get_cookie("session")
    after_value = after.value if after else None

    assert after_value is not None
    assert before_value != after_value, "the session id must be replaced on login"


def test_logout_invalidates_the_session(client, create_user):
    create_user(username="student", password="StrongPass1!")
    client.post("/login", data={"username": "student", "password": "StrongPass1!"})
    assert client.get("/").status_code == 200

    client.post("/logout")
    assert client.get("/").status_code == 302


# ---------------------------------------------------------------------------
# Open redirect
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "target",
    ["//evil.example", "http://evil.example", "https://evil.example/x", "\\\\evil.example"],
)
def test_login_refuses_external_next_targets(client, create_user, target):
    create_user(username="student", password="StrongPass1!")
    response = client.post(
        f"/login?next={target}",
        data={"username": "student", "password": "StrongPass1!"},
    )
    assert response.status_code == 302
    assert response.headers["Location"] in ("/", "/dashboard", "http://localhost/")
    assert "evil.example" not in response.headers["Location"].replace("%2F", "/")


def test_login_allows_internal_next_target(client, create_user):
    create_user(username="student", password="StrongPass1!")
    response = client.post(
        "/login?next=/_internal_path",
        data={"username": "student", "password": "StrongPass1!"},
    )
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/_internal_path")


# ---------------------------------------------------------------------------
# Headers
# ---------------------------------------------------------------------------
def test_security_headers_are_present(client):
    response = client.get("/login")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'self'" in response.headers["Content-Security-Policy"]
    assert response.headers["Referrer-Policy"] == "same-origin"


def test_authenticated_pages_are_not_cached(admin_client):
    response = admin_client.get("/dashboard")
    assert "no-store" in response.headers.get("Cache-Control", "")


# ---------------------------------------------------------------------------
# Proxy header handling
# ---------------------------------------------------------------------------
def test_x_forwarded_for_is_ignored_by_default(client, create_user, app):
    create_user(username="student", password="StrongPass1!")
    client.post(
        "/login",
        data={"username": "student", "password": "WrongPass1!"},
        headers={"X-Forwarded-For": "1.2.3.4"},
    )

    with app.app_context():
        row = database.query_one("SELECT * FROM login_logs ORDER BY id DESC LIMIT 1")
        assert row["ip_address"] == "127.0.0.1", "a spoofed header must not change the logged IP"


def test_x_forwarded_for_is_used_when_trusted(client, create_user, app):
    app.config["TRUST_PROXY_HEADERS"] = True
    create_user(username="student", password="StrongPass1!")
    client.post(
        "/login",
        data={"username": "student", "password": "WrongPass1!"},
        headers={"X-Forwarded-For": "1.2.3.4, 10.0.0.1"},
    )

    with app.app_context():
        row = database.query_one("SELECT * FROM login_logs ORDER BY id DESC LIMIT 1")
        assert row["ip_address"] == "1.2.3.4"


# ---------------------------------------------------------------------------
# Password handling limits
# ---------------------------------------------------------------------------
def test_password_longer_than_bcrypt_limit_is_rejected(client, app):
    long_password = "Aa1!" * 20        # 80 characters / 80 bytes
    response = client.post(
        "/register",
        data={
            "username": "student",
            "email": "student@example.local",
            "password": long_password,
            "confirm_password": long_password,
        },
    )
    assert "at most 72 bytes" in response.get_data(as_text=True)
    with app.app_context():
        assert database.count_users(database.get_db()) == 0


def test_passwords_never_appear_in_the_audit_log(client, create_user, app):
    create_user(username="student", password="StrongPass1!")
    client.post("/login", data={"username": "student", "password": "StrongPass1!"})
    client.post("/login", data={"username": "student", "password": "WrongSecret9!"})

    with app.app_context():
        rows = database.query_all("SELECT * FROM login_logs")
        blob = str([dict(row) for row in rows])
    assert "StrongPass1!" not in blob
    assert "WrongSecret9!" not in blob


def test_role_escalation_attempt_by_normal_user_is_forbidden(client, create_user, app):
    user = create_user(username="student", password="StrongPass1!", role="user")
    client.post("/login", data={"username": "student", "password": "StrongPass1!"})

    response = client.post(f"/users/{user['id']}/role")
    assert response.status_code == 403

    with app.app_context():
        row = database.find_user_by_id(database.get_db(), user["id"])
        assert row["role"] == "user", "a normal user must not be able to promote anyone"
