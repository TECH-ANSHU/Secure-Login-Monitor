"""
pytest fixtures shared by every test module.

Each test gets a brand-new SQLite database in a temporary directory, so tests
never touch instance/security.db and never affect each other.
"""

from __future__ import annotations

import os
import sys

import pytest

# Allow "import app" when pytest is run from the project root.
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import database                       # noqa: E402
from app import create_app            # noqa: E402
from modules.auth import hash_password  # noqa: E402


def make_app(tmp_path, **overrides):
    """Build a testing app with its own throw-away database."""
    settings = {
        "DATABASE_PATH": str(tmp_path / "test_security.db"),
        "WTF_CSRF_ENABLED": False,
        "TESTING": True,
    }
    settings.update(overrides)
    return create_app("testing", settings)


@pytest.fixture
def app(tmp_path):
    """Fresh app + fresh database for one test."""
    return make_app(tmp_path)


@pytest.fixture
def client(app):
    """Flask test client bound to the fixture app."""
    return app.test_client()


@pytest.fixture
def csrf_app(tmp_path):
    """App with CSRF protection switched ON (to prove it is enforced)."""
    return make_app(tmp_path, WTF_CSRF_ENABLED=True)


@pytest.fixture
def csrf_client(csrf_app):
    return csrf_app.test_client()


@pytest.fixture
def create_user(app):
    """Factory: create a user directly in the database, no HTTP round-trip."""

    def _create(username="student", email=None, password="StrongPass1!", role="user"):
        email = email or f"{username}@example.local"
        conn = database.connect(app.config["DATABASE_PATH"])
        try:
            user_id = database.create_user(
                conn, username.lower(), email.lower(), hash_password(password), role=role
            )
            conn.commit()
        finally:
            conn.close()
        return {"id": user_id, "username": username.lower(), "email": email.lower(),
                "password": password, "role": role}

    return _create


@pytest.fixture
def login(client):
    """Helper that performs a login POST and returns the response."""

    def _login(username, password):
        return client.post(
            "/login",
            data={"username": username, "password": password},
            follow_redirects=False,
        )

    return _login


@pytest.fixture
def admin_user(create_user):
    """An administrator account for the admin-page tests."""
    return create_user(
        username="boss", email="boss@example.local", password="BossPass1!", role="admin"
    )


@pytest.fixture
def admin_client(client, admin_user):
    """A test client already signed in as an administrator."""
    response = client.post(
        "/login", data={"username": admin_user["username"], "password": admin_user["password"]}
    )
    assert response.status_code == 302, "admin login fixture must succeed"
    return client
