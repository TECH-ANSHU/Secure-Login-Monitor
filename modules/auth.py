"""
modules/auth.py
===============
Registration, login, logout and the access-control decorators.

Security decisions made here (each one is a viva question):
  * Passwords are hashed with **bcrypt**, cost factor 12. bcrypt is
    deliberately slow and salts every hash, so stolen hashes are expensive
    to crack and identical passwords produce different hashes.
  * Login always shows the SAME message ("Invalid username or password"),
    so an attacker cannot tell whether a username exists.
  * A dummy bcrypt check runs when the user does not exist, so the response
    time does not leak account existence either.
  * ``session.clear()`` before login prevents *session fixation*.
  * All forms are Flask-WTF forms, so CSRF tokens are checked automatically.
"""

from __future__ import annotations

import re
from functools import wraps

import bcrypt
from flask import (Blueprint, abort, flash, make_response, redirect,
                   render_template, request, session, url_for)
from flask_wtf import FlaskForm
from wtforms import PasswordField, StringField, SubmitField
from wtforms.validators import DataRequired, EqualTo, Length, ValidationError

import database
from modules import detection, monitoring

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
BCRYPT_ROUNDS = 12          # ~0.25 s per hash on a normal laptop
GENERIC_LOGIN_ERROR = "Invalid username or password."

USERNAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{2,31}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")

SPECIAL_CHARS = set("!@#$%^&*()-_=+[]{};:,.<>?/|~`\"'\\")

# A tiny blocklist. Not a real dictionary attack defender â€” just stops the
# obvious choices a student demo always tries.
COMMON_PASSWORDS = {
    "password", "password1", "password123", "12345678", "123456789",
    "qwerty123", "admin123", "letmein1", "welcome1", "iloveyou",
    "changeme", "admin@123", "passw0rd", "abcd1234", "test1234",
}

# A fixed hash used only to burn the same CPU time when a username is unknown.
_DUMMY_HASH = bcrypt.hashpw(b"timing-equalisation-dummy", bcrypt.gensalt(rounds=BCRYPT_ROUNDS)).decode()

auth_bp = Blueprint("auth", __name__)


# ---------------------------------------------------------------------------
# Password helpers
# ---------------------------------------------------------------------------
def _bcrypt_rounds() -> int:
    """Work factor from config (12); falls back to 12 outside an app context."""
    try:
        from flask import current_app

        return int(current_app.config.get("BCRYPT_ROUNDS", BCRYPT_ROUNDS))
    except (RuntimeError, ImportError):
        return BCRYPT_ROUNDS


def hash_password(plain_password: str) -> str:
    """Return a bcrypt hash string suitable for the database."""
    return bcrypt.hashpw(
        plain_password.encode("utf-8"), bcrypt.gensalt(rounds=_bcrypt_rounds())
    ).decode("utf-8")


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Constant-time-ish comparison of a password against a stored hash."""
    if not plain_password or not password_hash:
        return False
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), password_hash.encode("utf-8"))
    except (ValueError, TypeError):
        # Corrupted/legacy hash: treat as a failed login, never crash.
        return False


def _is_common_password(password: str) -> bool:
    """Detect blocklisted passwords, ignoring a trailing digit/symbol suffix.

    "Password123!" and "password@1" are the same bad choice as "password",
    so we compare only the leading letters: "password123!" -> "password".
    """
    lowered = password.lower()
    if lowered in COMMON_PASSWORDS:
        return True
    stem = re.sub(r"[^a-z]+$", "", lowered)   # drop trailing digits/symbols
    return stem in COMMON_PASSWORDS


def password_problems(password: str, username: str = "") -> list[str]:
    """Return a list of human-readable rule violations (empty list = OK)."""
    problems: list[str] = []

    if len(password) < 8:
        problems.append("Password must be at least 8 characters long.")
    if len(password.encode("utf-8")) > 72:
        problems.append("Password must be at most 72 bytes (bcrypt limit).")
    if not any(c.islower() for c in password):
        problems.append("Password needs at least one lowercase letter.")
    if not any(c.isupper() for c in password):
        problems.append("Password needs at least one uppercase letter.")
    if not any(c.isdigit() for c in password):
        problems.append("Password needs at least one number.")
    if not any(c in SPECIAL_CHARS for c in password):
        problems.append("Password needs at least one special character (!@#$...).")
    if _is_common_password(password):
        problems.append("That password is too common. Choose something unique.")
    if username and username.lower() in password.lower():
        problems.append("Password must not contain your username.")

    return problems


# ---------------------------------------------------------------------------
# Forms (Flask-WTF gives us CSRF tokens for free)
# ---------------------------------------------------------------------------
class RegisterForm(FlaskForm):
    username = StringField("Username", validators=[DataRequired(), Length(min=3, max=32)])
    email = StringField("Email", validators=[DataRequired(), Length(max=120)])
    password = PasswordField("Password", validators=[DataRequired(), Length(max=128)])
    confirm_password = PasswordField(
        "Confirm password",
        validators=[DataRequired(), EqualTo("password", message="Passwords must match.")],
    )
    submit = SubmitField("Create account")

    def validate_username(self, field):
        username = (field.data or "").strip().lower()
        if not USERNAME_RE.match(username):
            raise ValidationError(
                "Username must be 3-32 characters, start with a letter, "
                "and contain only letters, numbers or underscore."
            )
        conn = database.get_db()
        if database.username_exists(conn, username):
            raise ValidationError("That username is already taken.")

    def validate_email(self, field):
        email = (field.data or "").strip().lower()
        if not EMAIL_RE.match(email) or len(email) > 120:
            raise ValidationError("Enter a valid email address.")
        conn = database.get_db()
        if database.email_exists(conn, email):
            raise ValidationError("That email is already registered.")

    def validate_password(self, field):
        password = field.data or ""
        problems = password_problems(password, self.username.data or "")
        if problems:
            raise ValidationError(" ".join(problems))


class LoginForm(FlaskForm):
    username = StringField("Username", validators=[DataRequired()])
    password = PasswordField("Password", validators=[DataRequired()])
    submit = SubmitField("Sign in")


# ---------------------------------------------------------------------------
# Session helpers
# ---------------------------------------------------------------------------
def start_session(user) -> None:
    """Log a user in: clear any old session first (session-fixation defence)."""
    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session["role"] = user["role"]


def current_user():
    """Return the logged-in user's DB row, or None."""
    user_id = session.get("user_id")
    if not user_id:
        return None
    return database.find_user_by_id(database.get_db(), user_id)


def _safe_next(target: str | None) -> str | None:
    """Allow only internal redirects (blocks open-redirect attacks)."""
    if not target:
        return None
    if not target.startswith("/") or target.startswith("//") or "\\" in target:
        return None
    return target


# ---------------------------------------------------------------------------
# Access-control decorators
# ---------------------------------------------------------------------------
def login_required(view):
    """Redirect to the login page when there is no valid session."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            flash("Please sign in to continue.", "warning")
            return redirect(url_for("auth.login", next=request.path))
        # The account may have been deleted since the session was created.
        if current_user() is None:
            session.clear()
            flash("Your session is no longer valid. Please sign in again.", "warning")
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    """Login required AND role == 'admin'. Normal users get a real 403."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            flash("Please sign in to continue.", "warning")
            return redirect(url_for("auth.login", next=request.path))
        user = current_user()
        if user is None:
            session.clear()
            return redirect(url_for("auth.login"))
        if user["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)

    return wrapped


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if session.get("user_id"):
        return redirect(url_for("home"))

    form = RegisterForm()
    if form.validate_on_submit():
        username = form.username.data.strip().lower()
        email = form.email.data.strip().lower()
        password = form.password.data

        conn = database.get_db()
        # Last-moment re-check: two requests can race past the form validators.
        if database.username_exists(conn, username) or database.email_exists(conn, email):
            flash("That username or email is already registered.", "error")
            return render_template("register.html", form=form), 409

        database.create_user(conn, username, email, hash_password(password), role="user")
        conn.commit()

        flash("Account created. You can sign in now.", "success")
        return redirect(url_for("auth.login"))

    # Field-level validation errors are rendered inline in register.html.
    return render_template("register.html", form=form)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user_id"):
        return redirect(url_for("home"))

    form = LoginForm()
    ip_address = monitoring.get_client_ip()

    # ------------------------------------------------------------------
    # A blocked IP never reaches the password check at all.
    # GET is still served (with a notice) so the user understands why.
    # ------------------------------------------------------------------
    block = monitoring.active_block(ip_address)
    if block is not None:
        if request.method == "POST":
            attempted = (request.form.get("username") or "unknown").strip().lower()[:64]
            monitoring.record_attempt(
                attempted, ip_address, "failed", monitoring.REASON_IP_BLOCKED
            )
            remaining = monitoring.seconds_until_unblock(block)
            wait_text = (
                f"{remaining} second(s)" if remaining < 60
                else f"about {(remaining + 59) // 60} minute(s)"
            )
            flash(
                f"Too many failed sign-in attempts from your network. "
                f"Try again in {wait_text}.",
                "error",
            )
            response = make_response(
                render_template("login.html", form=form, blocked_until=block["expires_at"]),
                429,
            )
            response.headers["Retry-After"] = str(remaining)
            return response

        return render_template("login.html", form=form, blocked_until=block["expires_at"])

    if form.validate_on_submit():
        username = (form.username.data or "").strip().lower()
        password = form.password.data or ""
        conn = database.get_db()
        user = database.find_user_by_username(conn, username)

        if user is None:
            # Burn the same CPU time as a real check (timing-attack defence).
            verify_password(password, _DUMMY_HASH)
            monitoring.record_attempt(
                username, ip_address, "failed", monitoring.REASON_UNKNOWN_USER
            )
            detection.evaluate_failed_login(username, ip_address)
            flash(GENERIC_LOGIN_ERROR, "error")
        elif not verify_password(password, user["password_hash"]):
            monitoring.record_attempt(
                username, ip_address, "failed", monitoring.REASON_BAD_PASSWORD
            )
            # Rule engine runs after the attempt is stored, so the failed
            # attempt itself is part of the count.
            detection.evaluate_failed_login(username, ip_address)
            flash(GENERIC_LOGIN_ERROR, "error")
        else:
            monitoring.record_attempt(username, ip_address, "success", None)
            detection.evaluate_successful_login(username, ip_address)
            start_session(user)
            flash(f"Welcome back, {user['username']}.", "success")
            return redirect(_safe_next(request.args.get("next")) or url_for("home"))

    elif request.method == "POST":
        monitoring.record_attempt(
            (request.form.get("username") or "unknown"),
            ip_address, "failed", monitoring.REASON_MISSING_FIELDS,
        )
        flash("Please enter both username and password.", "error")

    return render_template("login.html", form=form)


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    flash("You have been signed out.", "success")
    return redirect(url_for("auth.login"))
