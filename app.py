"""
app.py
======
Application entry point: builds the Flask app, switches on CSRF protection,
initialises the database, registers blueprints, and adds security headers.

Run it with:
    python app.py
"""

from __future__ import annotations

import os
import sys
from datetime import datetime

from flask import Flask, jsonify, render_template, request, session, url_for
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.routing import BuildError

import database
from config import BASE_DIR, get_config
from modules import dashboard, views
from modules.auth import auth_bp, current_user, login_required

csrf = CSRFProtect()

# Sidebar navigation. "endpoint" is looked up with url_for(); if the
# blueprint does not exist yet the link is rendered as disabled, so the
# menu is always accurate without hard-coding booleans.
NAV_ITEMS = [
    {"endpoint": "home",            "label": "Overview",        "icon": "home",   "admin_only": False},
    {"endpoint": "dashboard.index", "label": "Dashboard",       "icon": "grid",   "admin_only": True},
    {"endpoint": "admin.logs",      "label": "Login Logs",      "icon": "list",   "admin_only": True},
    {"endpoint": "admin.alerts",    "label": "Security Alerts", "icon": "bell",   "admin_only": True},
    {"endpoint": "admin.blocked",   "label": "Blocked IPs",     "icon": "shield", "admin_only": True},
    {"endpoint": "admin.users",     "label": "User Management", "icon": "users",  "admin_only": True},
]


def create_app(config_name: str | None = None, overrides: dict | None = None) -> Flask:
    """Create and configure a Flask application instance.

    Tests call ``create_app("testing", {"DATABASE_PATH": ...})`` to get an
    isolated app, so pytest never touches the real database.
    """
    app = Flask(
        __name__,
        template_folder=os.path.join(BASE_DIR, "templates"),
        static_folder=os.path.join(BASE_DIR, "static"),
    )

    app.config.from_object(get_config(config_name))
    if overrides:
        app.config.update(overrides)

    # ---- Refuse to start in production with unsafe settings -----------
    if app.config.get("ENV_NAME") == "production":
        if not app.config.get("SECRET_KEY"):
            raise RuntimeError(
                "SECRET_KEY is missing. Set it in .env or the environment "
                "before running in production."
            )
        if not app.config.get("SESSION_COOKIE_SECURE"):
            raise RuntimeError(
                "Production requires SESSION_COOKIE_SECURE=1 (HTTPS-only cookies)."
            )
    elif str(app.config.get("SECRET_KEY", "")).startswith("dev-only-insecure-key"):
        print(
            "[WARN] Using the built-in DEVELOPMENT secret key. "
            "Copy .env.example to .env and set a real SECRET_KEY.",
            file=sys.stderr,
        )

    # ---- Filesystem + database ----------------------------------------
    os.makedirs(app.config["INSTANCE_DIR"], exist_ok=True)
    database.init_app(app)

    # ---- Extensions ---------------------------------------------------
    csrf.init_app(app)

    # ---- Blueprints ---------------------------------------------------
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard.bp)
    app.register_blueprint(views.bp)

    # ------------------------------------------------------------------
    # Jinja filters
    # ------------------------------------------------------------------
    @app.template_filter("localtime")
    def localtime_filter(value, fmt: str = "%d %b %H:%M"):
        """Render a stored UTC timestamp in the viewer's local time."""
        if not value:
            return "\u2014"   # em dash placeholder, kept as an escape so the
                              # source file stays pure ASCII
        try:
            moment = database.from_db_time(str(value))
        except (ValueError, TypeError):
            return value
        return moment.astimezone().strftime(fmt)

    # ------------------------------------------------------------------
    # Template helpers: build the sidebar from NAV_ITEMS
    # ------------------------------------------------------------------
    @app.context_processor
    def inject_nav():
        items = []
        for item in NAV_ITEMS:
            try:
                url = url_for(item["endpoint"])
            except BuildError:
                url = None
            items.append(
                {
                    **item,
                    "url": url,
                    "active": url is not None and request.endpoint == item["endpoint"],
                }
            )
        return {"nav_items": items, "current_year": datetime.now().year}

    # ------------------------------------------------------------------
    # Security headers on every response
    # ------------------------------------------------------------------
    @app.after_request
    def add_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        # Only our own code, styles, scripts and images may load.
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self'; "
            "script-src 'self'; font-src 'self'; connect-src 'self'; "
            "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        )
        # Authenticated pages must not be left in browser caches.
        if session.get("user_id"):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            response.headers["Pragma"] = "no-cache"
        return response

    # ------------------------------------------------------------------
    # Routes
    # ------------------------------------------------------------------
    @app.route("/health")
    def health():
        """Tiny JSON endpoint used to prove the server is alive."""
        return jsonify(
            status="ok",
            environment=app.config.get("ENV_NAME"),
            database=os.path.basename(app.config["DATABASE_PATH"]),
            time=datetime.now().isoformat(timespec="seconds"),
        )

    @app.route("/")
    @login_required
    def home():
        """Temporary landing page; becomes a redirect to the dashboard later."""
        conn = database.get_db()
        stats = {
            "user_count": database.count_users(conn),
            "log_count": conn.execute("SELECT COUNT(*) FROM login_logs").fetchone()[0],
        }
        return render_template("home.html", user=current_user(), stats=stats)

    # ------------------------------------------------------------------
    # Friendly error pages (never leak stack traces to the browser)
    # ------------------------------------------------------------------
    @app.errorhandler(403)
    def forbidden(_error):
        return (
            render_template(
                "error.html",
                code=403,
                title="Access denied",
                message="You do not have permission to view this page.",
            ),
            403,
        )

    @app.errorhandler(404)
    def not_found(_error):
        return (
            render_template(
                "error.html",
                code=404,
                title="Page not found",
                message="The page you asked for does not exist.",
            ),
            404,
        )

    @app.errorhandler(400)
    def bad_request(_error):
        return (
            render_template(
                "error.html",
                code=400,
                title="Bad request",
                message="The request could not be understood.",
            ),
            400,
        )

    @app.errorhandler(CSRFError)
    def handle_csrf_error(error):
        # Expired or missing CSRF token: this is a security event, not a bug.
        return (
            render_template(
                "error.html",
                code=400,
                title="Security check failed",
                message="Your form token was missing or expired. Please go back and try again.",
            ),
            400,
        )

    @app.errorhandler(500)
    def server_error(_error):
        return (
            render_template(
                "error.html",
                code=500,
                title="Server error",
                message="Something went wrong on our side. Please try again.",
            ),
            500,
        )

    return app


# Development server
app = create_app()

if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5000"))
    print(f"[INFO] Starting Secure Login Monitor on http://{host}:{port}")
    app.run(host=host, port=port, debug=app.config.get("DEBUG", False))
