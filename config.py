"""
config.py
=========
Single place where the app reads its settings from environment variables.

Nothing here is secret by itself: every value is loaded at runtime from the
process environment or from the local ``.env`` file (which is gitignored).
This lets the same code run in development and in production without edits.

Security idea: the SECRET_KEY is NEVER hard-coded. Sessions are signed with
it, so a leaked hard-coded key would let an attacker forge session cookies.
"""

from __future__ import annotations

import os
import secrets
from datetime import timedelta

from dotenv import load_dotenv

# Absolute path of the project root (the folder holding this file).
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Load .env into os.environ if the file exists. Existing real environment
# variables always win (load_dotenv does not overwrite by default), so
# `set SECRET_KEY=...` in PowerShell beats the .env file.
load_dotenv(os.path.join(BASE_DIR, ".env"))


def _env(name: str, default: str = "") -> str:
    """Read a string environment variable, stripping accidental spaces."""
    value = os.environ.get(name, default)
    return value.strip() if isinstance(value, str) else value


def _env_int(name: str, default: int) -> int:
    """Read an int environment variable; fall back safely if it is garbage."""
    raw = os.environ.get(name)
    if raw is None or str(raw).strip() == "":
        return default
    try:
        return int(str(raw).strip())
    except ValueError:
        return default


def _env_bool(name: str, default: bool = False) -> bool:
    """Read a truthy flag: 1/true/yes/on (case-insensitive)."""
    raw = os.environ.get(name)
    if raw is None or str(raw).strip() == "":
        return default
    return str(raw).strip().lower() in {"1", "true", "yes", "on"}


class BaseConfig:
    """Settings shared by every environment."""

    # ---------- Flask core ----------
    # Replaced per-environment below; production refuses to start without one.
    SECRET_KEY: str | None = None

    # ---------- Filesystem ----------
    BASE_DIR = BASE_DIR
    INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
    DATABASE_PATH = os.path.join(
        BASE_DIR, _env("DATABASE_PATH", os.path.join("instance", "security.db"))
    )

    # ---------- Cookies / sessions ----------
    # Prevents JavaScript from reading the session cookie (blocks the most
    # common XSS session-theft trick).
    SESSION_COOKIE_HTTPONLY = True
    # "Lax" means the cookie is not sent on most cross-site requests, which
    # is the main CSRF defence at the cookie layer.
    SESSION_COOKIE_SAMESITE = "Lax"
    # Must be True in production (HTTPS only).
    SESSION_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", False)
    # Sessions expire on their own, even if the tab stays open.
    PERMANENT_SESSION_LIFETIME = timedelta(
        minutes=_env_int("SESSION_LIFETIME_MINUTES", 30)
    )

    # ---------- CSRF ----------
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600  # token valid for one hour

    # ---------- Anti-cache for authenticated pages ----------
    # (templates send no-store headers so the browser "Back" button cannot
    # show another user's dashboard after logout)

    # ---------- Brute-force detection (rule based) ----------
    # N failed attempts from one IP inside the window => block the IP.
    BRUTE_FORCE_MAX_ATTEMPTS = _env_int("BRUTE_FORCE_MAX_ATTEMPTS", 5)
    BRUTE_FORCE_WINDOW_SECONDS = _env_int("BRUTE_FORCE_WINDOW_SECONDS", 60)
    BRUTE_FORCE_BLOCK_SECONDS = _env_int("BRUTE_FORCE_BLOCK_SECONDS", 300)

    # ---------- Anomaly rules (rule based, NOT machine learning) ----------
    ANOMALY_DISTINCT_USERNAME_THRESHOLD = _env_int(
        "ANOMALY_DISTINCT_USERNAME_THRESHOLD", 5
    )
    ANOMALY_BUSINESS_START_HOUR = _env_int("ANOMALY_BUSINESS_START_HOUR", 6)
    ANOMALY_BUSINESS_END_HOUR = _env_int("ANOMALY_BUSINESS_END_HOUR", 22)

    # "Many failures in a short time" burst rule (wider than the brute-force
    # window so it can also catch slow, spread-out guessing).
    ALERT_BURST_ATTEMPTS = _env_int("ALERT_BURST_ATTEMPTS", 10)
    ALERT_BURST_WINDOW_SECONDS = _env_int("ALERT_BURST_WINDOW_SECONDS", 300)

    # "Repeated failures against one account from one IP".
    ALERT_REPEAT_ATTEMPTS = _env_int("ALERT_REPEAT_ATTEMPTS", 3)

    # Repeat-offender rule: how many earlier alerts from one IP count.
    ALERT_REPEAT_OFFENDER_COUNT = _env_int("ALERT_REPEAT_OFFENDER_COUNT", 3)
    ALERT_REPEAT_OFFENDER_WINDOW_SECONDS = _env_int(
        "ALERT_REPEAT_OFFENDER_WINDOW_SECONDS", 86400
    )

    # Do not re-create the same alert for the same IP inside this period,
    # otherwise one attack would generate hundreds of identical rows.
    ALERT_COOLDOWN_SECONDS = _env_int("ALERT_COOLDOWN_SECONDS", 600)

    # ---------- Proxy handling ----------
    # X-Forwarded-For can be forged by the client. Only trust it when the app
    # really sits behind a reverse proxy we control.
    TRUST_PROXY_HEADERS = _env_bool("TRUST_PROXY_HEADERS", False)

    # ---------- Password policy ----------
    PASSWORD_MIN_LENGTH = 8
    PASSWORD_MAX_LENGTH = 72  # bcrypt silently truncates past 72 bytes
    USERNAME_MIN_LENGTH = 3
    USERNAME_MAX_LENGTH = 32
    # bcrypt work factor. 12 is the production value; tests lower it to keep
    # the suite fast (never lower it for real users).
    BCRYPT_ROUNDS = _env_int("BCRYPT_ROUNDS", 12)

    # ---------- Misc ----------
    JSON_SORT_KEYS = False


class DevelopmentConfig(BaseConfig):
    """Local machine: readable errors, no HTTPS, live reload."""

    DEBUG = True
    TESTING = False
    ENV_NAME = "development"

    # Convenience dev-only key so the app boots without a .env file.
    # It is printed as a warning by app.py so nobody ships it by accident.
    SECRET_KEY = _env("SECRET_KEY") or "dev-only-insecure-key-do-not-use-in-production"

    SESSION_COOKIE_SECURE = False


class ProductionConfig(BaseConfig):
    """Real deployment: HTTPS cookies, no debugger, hard checks."""

    DEBUG = False
    TESTING = False
    ENV_NAME = "production"

    # No fallback. app.py raises a clear error if this is missing.
    SECRET_KEY = _env("SECRET_KEY")

    SESSION_COOKIE_SECURE = True
    WTF_CSRF_SSL_STRICT = True
    PREFERRED_URL_SCHEME = "https"


class TestingConfig(BaseConfig):
    """pytest: isolated database, CSRF off so tests can post forms directly."""

    DEBUG = False
    TESTING = True
    ENV_NAME = "testing"

    SECRET_KEY = "testing-key-not-a-real-secret"
    WTF_CSRF_ENABLED = False
    SESSION_COOKIE_SECURE = False

    DATABASE_PATH = os.path.join(BASE_DIR, "instance", "test_security.db")

    # Small, fast thresholds so tests do not need long loops.
    BRUTE_FORCE_MAX_ATTEMPTS = 5
    BRUTE_FORCE_WINDOW_SECONDS = 60
    BRUTE_FORCE_BLOCK_SECONDS = 300
    # Cost 4 keeps bcrypt fast in the test suite (~1 ms instead of ~250 ms).
    BCRYPT_ROUNDS = 4


_CONFIGS = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
    "testing": TestingConfig,
}


def get_config(name: str | None = None):
    """Return the config class for FLASK_ENV (default: development)."""
    key = (name or _env("FLASK_ENV", "development")).strip().lower()
    if key not in _CONFIGS:
        key = "development"
    return _CONFIGS[key]


__all__ = [
    "BaseConfig",
    "DevelopmentConfig",
    "ProductionConfig",
    "TestingConfig",
    "get_config",
    "BASE_DIR",
    "secrets",
]
