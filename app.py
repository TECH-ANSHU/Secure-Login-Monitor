"""
app.py
======
Application entry point. Builds the Flask app, wires in configuration and
security headers, and starts the development server.

Run it with:
    python app.py
"""

from __future__ import annotations

import os
import secrets
import sys
from datetime import datetime

from flask import Flask, jsonify, render_template_string

from config import BASE_DIR, get_config

# --------------------------------------------------------------------------
# Application factory
# --------------------------------------------------------------------------
def create_app(config_name: str | None = None) -> Flask:
    """Create and configure a Flask application instance.

    Using a factory (instead of a module-level ``app = Flask(__name__)``)
    means tests can build their own throw-away app with the testing config,
    so pytest never touches the real database.
    """
    app = Flask(
        __name__,
        template_folder=os.path.join(BASE_DIR, "templates"),
        static_folder=os.path.join(BASE_DIR, "static"),
    )

    config_class = get_config(config_name)
    app.config.from_object(config_class)

    # ---- Fail loudly if production has no SECRET_KEY -------------------
    if app.config.get("ENV_NAME") == "production":
        if not app.config.get("SECRET_KEY"):
            raise RuntimeError(
                "SECRET_KEY is missing. Set it in .env or the environment "
                "before running in production."
            )
        if not app.config.get("SESSION_COOKIE_SECURE"):
            raise RuntimeError(
                "Production requires SESSION_COOKIE_SECURE=1 (HTTPS cookies)."
            )
    elif app.config.get("SECRET_KEY", "").startswith("dev-only-insecure-key"):
        print(
            "[WARN] Using the built-in DEVELOPMENT secret key. "
            "Copy .env.example to .env and set a real SECRET_KEY.",
            file=sys.stderr,
        )

    # ---- Make sure instance/ exists (SQLite lives there) --------------
    os.makedirs(app.config["INSTANCE_DIR"], exist_ok=True)

    # ------------------------------------------------------------------
    # Security headers on every response
    # ------------------------------------------------------------------
    @app.after_request
    def add_security_headers(response):
        # Stop browsers from guessing a file is a different type
        response.headers["X-Content-Type-Options"] = "nosniff"
        # Do not let other sites embed our pages in a frame (clickjacking)
        response.headers["X-Frame-Options"] = "DENY"
        # Do not leak the full URL to third parties
        response.headers["Referrer-Policy"] = "same-origin"
        # Explicitly forbid powerful browser APIs we do not use
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        return response

    # ------------------------------------------------------------------
    # Routes
    # ------------------------------------------------------------------
    @app.route("/health")
    def health():
        """Tiny JSON endpoint — proves the server is alive."""
        return jsonify(
            status="ok",
            environment=app.config.get("ENV_NAME"),
            time=datetime.now().isoformat(timespec="seconds"),
        )

    @app.route("/")
    def hello():
        """TEMPORARY hello page for Phase 1 — replaced by the login
        redirect in Phase 2."""
        return render_template_string(HELLO_PAGE, app_name="Secure Login Monitor")

    # ------------------------------------------------------------------
    # Friendly error pages (no stack traces shown to the user)
    # ------------------------------------------------------------------
    @app.errorhandler(404)
    def not_found(_error):
        return render_template_string(ERROR_PAGE, code=404, message="Page not found"), 404

    @app.errorhandler(403)
    def forbidden(_error):
        return (
            render_template_string(
                ERROR_PAGE, code=403, message="You do not have permission to view this page."
            ),
            403,
        )

    return app


# --------------------------------------------------------------------------
# Phase-1 placeholder pages (inline HTML so no extra template files yet)
# --------------------------------------------------------------------------
HELLO_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{ app_name }} — Phase 1</title>
  <style>
    :root { --navy:#0b1220; --charcoal:#141b2b; --cyan:#22d3ee; --blue:#3b82f6; }
    * { box-sizing: border-box; }
    body {
      margin:0; min-height:100vh; display:grid; place-items:center;
      background:radial-gradient(circle at 20% 0%, #16233c 0%, var(--navy) 55%);
      color:#e6edf7; font-family:"Segoe UI", system-ui, sans-serif;
    }
    .card {
      background:var(--charcoal); border:1px solid #24304a; border-radius:16px;
      padding:40px 46px; text-align:center; max-width:560px;
      box-shadow:0 18px 50px rgba(0,0,0,.45);
    }
    h1 { margin:0 0 6px; font-size:1.6rem; letter-spacing:.2px; }
    .brand { color:var(--cyan); }
    .badge {
      display:inline-block; margin-bottom:18px; padding:5px 12px; border-radius:999px;
      font-size:.72rem; letter-spacing:.14em; text-transform:uppercase;
      background:rgba(34,211,238,.12); color:var(--cyan); border:1px solid rgba(34,211,238,.35);
    }
    p { color:#9fb0c9; line-height:1.6; margin:.5rem 0; }
    code {
      background:#0b1220; border:1px solid #24304a; border-radius:6px;
      padding:2px 6px; color:#7dd3fc; font-size:.86rem;
    }
    .ok { color:#34d399; font-weight:600; }
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">Phase 1 · Setup complete</div>
    <h1><span class="brand">Secure Login</span> &amp; Brute-Force Monitor</h1>
    <p>Flask is running, Jinja is rendering, and the project layout is in place.</p>
    <p class="ok">✔ Server OK &nbsp;·&nbsp; ✔ Templates OK &nbsp;·&nbsp; ✔ venv OK</p>
    <p style="margin-top:18px;font-size:.85rem">
      Health check: <code>/health</code>
    </p>
  </div>
</body>
</html>"""

ERROR_PAGE = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>{{ code }}</title>
<style>
  body{background:#0b1220;color:#e6edf7;font-family:"Segoe UI",system-ui,sans-serif;
       display:grid;place-items:center;min-height:100vh;margin:0;text-align:center}
  h1{font-size:3rem;margin:0;color:#22d3ee}
  a{color:#7dd3fc}
</style></head>
<body><div><h1>{{ code }}</h1><p>{{ message }}</p><p><a href="/">Go home</a></p></div></body>
</html>"""


# --------------------------------------------------------------------------
# Development server
# --------------------------------------------------------------------------
app = create_app()

if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5000"))
    print(f"[INFO] Starting Secure Login Monitor on http://{host}:{port}")
    app.run(host=host, port=port, debug=app.config.get("DEBUG", False))
