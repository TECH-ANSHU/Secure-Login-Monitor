# Secure Login & Brute-Force Activity Monitor

**An Authentication Auditing, Anomaly Analysis, and Real-Time Monitoring System**

Course: **Cybersecurity: Analysis and Monitoring (CSE 4166)** — SOA University

Team: **Anshuman Polai · Numan Raza · Pradeep Palai**

---

> **Build status:** Phases 1-5 complete (setup, authentication, monitoring and
> detection, dashboard, attack simulation and security testing). Full
> documentation is completed in Phase 6.

## What this project is

A small Flask web application that stores user accounts securely, records every
login attempt, and uses **rule-based** detection (not AI/ML) to flag brute-force
attacks and suspicious login behaviour. An admin dashboard shows the activity in
real time with Chart.js graphs.

## Quick start (Windows PowerShell)

```powershell
cd C:\Users\hibrid\Documents\Gpro\secure_login_monitor

# 1. Activate the virtual environment
.\venv\Scripts\activate

# 2. Install dependencies (only needed once)
python -m pip install -r requirements.txt

# 3. Create your local .env (only needed once)
Copy-Item .env.example .env
#    then edit .env and set a real SECRET_KEY

# 4. Run
python app.py
```

Open <http://127.0.0.1:5000>. Health check: <http://127.0.0.1:5000/health>.

## Layout

```
secure_login_monitor/
├── app.py              # Flask app factory, security headers, routes
├── config.py           # dev / production / testing configuration
├── database.py         # SQLite schema + helpers
├── requirements.txt    # pinned dependencies
├── .env.example        # template for secrets (real .env is gitignored)
├── modules/            # auth, monitoring, detection, alerts (blueprints)
├── templates/          # Jinja2 pages
├── static/             # CSS, JS, images
├── tests/              # pytest suites
├── scripts/            # seed_admin.py, simulate_bruteforce.py
└── instance/           # security.db lives here at runtime (gitignored)
```

## Security notes (short version)

- Passwords are hashed with **bcrypt** (cost 12) — never stored or logged in plain text.
- `SECRET_KEY` comes from the environment, never from committed code.
- CSRF protection on every form (Flask-WTF), secure cookie flags, server-side validation.
- Every SQL statement uses parameterized queries (`?` placeholders).
- Admin-only routes check the session role and return **403** for normal users.
