"""
tests/test_auth.py
==================
Proves the authentication rules actually work:

  * registration validates input and stores only a bcrypt hash
  * duplicate username / email are rejected
  * login works with the right password and fails with a generic message
    for a wrong password AND for a username that does not exist
  * logout clears the session
  * protected pages redirect anonymous visitors
  * CSRF tokens are enforced
  * the session cookie carries HttpOnly / SameSite flags
"""

from __future__ import annotations

import bcrypt
import pytest

import database


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def register(client, username="student", email="student@example.local",
             password="StrongPass1!", confirm=None):
    return client.post(
        "/register",
        data={
            "username": username,
            "email": email,
            "password": password,
            "confirm_password": confirm if confirm is not None else password,
        },
    )


def fetch_user(app, username):
    conn = database.connect(app.config["DATABASE_PATH"])
    try:
        return database.find_user_by_username(conn, username)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------
def test_register_stores_bcrypt_hash_not_plaintext(app, client):
    response = register(client)
    assert response.status_code == 302, "successful registration should redirect"

    row = fetch_user(app, "student")
    assert row is not None
    assert row["password_hash"] != "StrongPass1!"
    assert row["password_hash"].startswith("$2b$"), "must be a bcrypt hash"
    assert bcrypt.checkpw(b"StrongPass1!", row["password_hash"].encode())
    assert row["role"] == "user", "self-registration must never create an admin"


def test_register_normalises_username_and_email(client, app):
    register(client, username="  Student  ", email="Student@Example.Local")
    row = fetch_user(app, "student")
    assert row is not None
    assert row["email"] == "student@example.local"


def test_register_rejects_duplicate_username_case_insensitive(client, create_user):
    create_user(username="student")
    response = register(client, username="STUDENT", email="other@example.local")
    body = response.get_data(as_text=True)
    assert response.status_code == 200
    assert "already taken" in body


def test_register_rejects_duplicate_email(client, create_user):
    create_user(username="first", email="same@example.local")
    response = register(client, username="second", email="SAME@example.local")
    assert response.status_code == 200
    assert "already registered" in response.get_data(as_text=True)


@pytest.mark.parametrize(
    "password, expected",
    [
        ("Ab1!", "at least 8"),                 # too short
        ("alllowercase1!", "uppercase"),        # no uppercase
        ("ALLUPPERCASE1!", "lowercase"),        # no lowercase
        ("NoDigitsHere!", "number"),            # no digit
        ("NoSpecials123", "special character"), # no special char
        ("Password123!", "too common"),         # blocklist
    ],
)
def test_register_rejects_weak_passwords(client, password, expected):
    response = register(client, password=password)
    body = response.get_data(as_text=True)
    assert response.status_code == 200
    assert expected in body
    assert fetch_user(client.application, "student") is None


def test_register_rejects_password_containing_username(client):
    response = register(client, username="student", password="Student_2026!")
    assert "must not contain your username" in response.get_data(as_text=True)


@pytest.mark.parametrize("username", ["ab", "1student", "st udent", "st@dent", "a" * 33])
def test_register_rejects_invalid_username(client, username):
    response = register(client, username=username)
    assert response.status_code == 200
    assert "Username must be 3-32 characters" in response.get_data(as_text=True)


def test_register_rejects_mismatched_confirmation(client):
    response = register(client, confirm="Different1!")
    assert "Passwords must match" in response.get_data(as_text=True)


def test_two_users_with_same_password_get_different_hashes(app, create_user):
    create_user(username="alpha", password="SamePass1!")
    create_user(username="beta", password="SamePass1!")
    conn = database.connect(app.config["DATABASE_PATH"])
    try:
        rows = conn.execute(
            "SELECT username, password_hash FROM users ORDER BY username"
        ).fetchall()
    finally:
        conn.close()
    assert rows[0]["password_hash"] != rows[1]["password_hash"], "bcrypt salts every hash"


# ---------------------------------------------------------------------------
# Login / logout
# ---------------------------------------------------------------------------
def test_login_success_starts_session(client, create_user):
    create_user(username="student", password="StrongPass1!")
    response = client.post("/login", data={"username": "student", "password": "StrongPass1!"})
    assert response.status_code == 302
    with client.session_transaction() as session:
        assert session["username"] == "student"
        assert session["role"] == "user"
        assert session["user_id"] == 1


def test_login_is_case_insensitive_on_username(client, create_user):
    create_user(username="student", password="StrongPass1!")
    response = client.post("/login", data={"username": "STUDENT", "password": "StrongPass1!"})
    assert response.status_code == 302
    with client.session_transaction() as session:
        assert session["username"] == "student"


def test_login_wrong_password_shows_generic_message(client, create_user):
    create_user(username="student", password="StrongPass1!")
    response = client.post("/login", data={"username": "student", "password": "WrongPass1!"})
    body = response.get_data(as_text=True)
    assert response.status_code == 200
    assert "Invalid username or password" in body
    with client.session_transaction() as session:
        assert "user_id" not in session


def test_login_unknown_user_message_is_identical(client, create_user):
    """A wrong password and a missing account must look exactly the same."""
    create_user(username="student", password="StrongPass1!")

    wrong_password = client.post(
        "/login", data={"username": "student", "password": "WrongPass1!"}
    ).get_data(as_text=True)
    unknown_user = client.post(
        "/login", data={"username": "ghost", "password": "WrongPass1!"}
    ).get_data(as_text=True)

    assert "Invalid username or password" in wrong_password
    assert "Invalid username or password" in unknown_user
    # Neither page may hint that the account does or does not exist.
    for leak in ("no such user", "unknown user", "not registered", "does not exist"):
        assert leak not in unknown_user.lower()


def test_logout_clears_session(client, create_user):
    create_user(username="student", password="StrongPass1!")
    client.post("/login", data={"username": "student", "password": "StrongPass1!"})
    response = client.post("/logout")
    assert response.status_code == 302
    with client.session_transaction() as session:
        assert "user_id" not in session
        assert "username" not in session


def test_home_requires_login(client):
    response = client.get("/")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_home_renders_for_logged_in_user(client, create_user):
    create_user(username="student", password="StrongPass1!")
    client.post("/login", data={"username": "student", "password": "StrongPass1!"})
    response = client.get("/")
    assert response.status_code == 200
    assert "student" in response.get_data(as_text=True)


# ---------------------------------------------------------------------------
# Security details
# ---------------------------------------------------------------------------
def test_session_cookie_is_httponly_and_samesite(client, create_user):
    create_user(username="student", password="StrongPass1!")
    response = client.post("/login", data={"username": "student", "password": "StrongPass1!"})
    cookie = response.headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie


def test_csrf_protection_blocks_post_without_token(csrf_client):
    response = csrf_client.post("/login", data={"username": "x", "password": "y"})
    assert response.status_code == 400
    assert "Security check failed" in response.get_data(as_text=True)


def test_csrf_token_from_form_allows_registration(csrf_client):
    import re

    page = csrf_client.get("/register").get_data(as_text=True)
    match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', page)
    assert match, "register page must include a CSRF token"
    token = match.group(1)

    response = csrf_client.post(
        "/register",
        data={
            "csrf_token": token,
            "username": "csrfuser",
            "email": "csrfuser@example.local",
            "password": "StrongPass1!",
            "confirm_password": "StrongPass1!",
        },
    )
    assert response.status_code == 302, "a valid token must be accepted"


def test_password_is_never_returned_in_html(client, create_user):
    create_user(username="student", password="StrongPass1!")
    response = client.post("/login", data={"username": "student", "password": "StrongPass1!"})
    assert "StrongPass1!" not in response.get_data(as_text=True)
