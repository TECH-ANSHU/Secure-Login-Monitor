# Secure Login & Brute-Force Activity Monitor

**An Authentication Auditing, Anomaly Analysis, and Real-Time Monitoring System**

| | |
|---|---|
| **Course** | Cybersecurity: Analysis and Monitoring (CSE 4166) |
| **University** | SOA University |
| **Team** | Anshuman Polai · Numan Raza · Pradeep Palai |
| **Stack** | Python 3.15 · Flask 3.1 · SQLite · bcrypt 5.1 · Flask-WTF · Chart.js 4.4 |
| **Platform** | Windows 10/11 (PowerShell) |

---

## Table of contents

1. [What this project does](#1-what-this-project-does)
2. [Screenshots](#2-screenshots)
3. [Quick start](#3-quick-start)
4. [Accounts and resetting the data](#4-accounts-and-resetting-the-data)
5. [Architecture](#5-architecture)
6. [Workflow diagrams](#6-workflow-diagrams)
7. [File-by-file explanation](#7-file-by-file-explanation)
8. [Database schema](#8-database-schema)
9. [Detection rules (rule-based, not AI)](#9-detection-rules-rule-based-not-ai)
10. [Security measures](#10-security-measures)
11. [Development vs production configuration](#11-development-vs-production-configuration)
12. [X-Forwarded-For: how it should and should not be trusted](#12-x-forwarded-for-how-it-should-and-should-not-be-trusted)
13. [Testing](#13-testing)
14. [Test cases with expected output](#14-test-cases-with-expected-output)
15. [Demo script for the presentation](#15-demo-script-for-the-presentation)
16. [Viva questions and answers](#16-viva-questions-and-answers)
17. [Limitations](#17-limitations)
18. [Future work](#18-future-work)
19. [Troubleshooting](#19-troubleshooting)
20. [Build history](#20-build-history)

---

## 1. What this project does

A small web application that:

1. **Registers and authenticates users** with passwords hashed by bcrypt.
2. **Records every login attempt** (username, IP, time, result, reason) in SQLite.
3. **Detects attacks with readable rules** — 5 failed logins from one IP in 60
   seconds triggers a High alert and a temporary, self-expiring IP block.
4. **Analyses anomalies** — spraying, bursts, repeat offenders, unusual-hour logins.
5. **Shows everything on an admin dashboard** that refreshes itself every 5 seconds
   with Chart.js graphs, plus pages for logs, alerts, blocked IPs and users.

> **Important:** the detection is **rule-based** (fixed thresholds written in
> Python, configurable in `.env`). There is **no AI or machine learning** anywhere
> in this project. This is stated in the UI as well.

---

## 2. Screenshots

| Page | Image |
|---|---|
| Admin dashboard | ![Dashboard](screenshots/phase4_dashboard.png) |
| Login logs | ![Logs](screenshots/phase4_logs.png) |
| Security alerts | ![Alerts](screenshots/phase4_alerts.png) |
| Blocked / suspicious IPs | ![Blocked](screenshots/phase4_blocked.png) |
| User management | ![Users](screenshots/phase4_users.png) |
| Login blocked after brute force | ![Blocked login](screenshots/phase3_blocked.png) |
| Login page | ![Login](screenshots/phase2_login.png) |
| Register page | ![Register](screenshots/phase2_register.png) |

---

## 3. Quick start

Open **PowerShell** and run these commands one block at a time.

### 3.1 Go to the project and create the virtual environment

```powershell
cd C:\Users\hibrid\Documents\Gpro\secure_login_monitor
python -m venv venv
.\venv\Scripts\activate
```

> If activation is blocked by the execution policy, run once:
> `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`

### 3.2 Install dependencies

```powershell
python -m pip install -r requirements.txt
```

Installs exactly: Flask 3.1.3, Werkzeug 3.1.9, Flask-WTF 1.3.0, WTForms 3.3.2,
bcrypt 5.1.0, python-dotenv 1.2.4, pytest 9.2.0.

### 3.3 Create your local secrets file

```powershell
Copy-Item .env.example .env
python -c "import secrets; print(secrets.token_hex(32))"
```

Paste the printed 64-character string into `.env` as `SECRET_KEY=...`, and set
`ADMIN_PASSWORD` to a password that satisfies the policy (8+ characters, upper,
lower, digit, special, and it must not contain the username).

`.env` is gitignored — it never leaves your machine.

### 3.4 Create the admin account and start the server

```powershell
python scripts/seed_admin.py
python app.py
```

Open <http://127.0.0.1:5000>. Health check: <http://127.0.0.1:5000/health>.

### 3.5 Try the attack simulator (second terminal)

```powershell
cd C:\Users\hibrid\Documents\Gpro\secure_login_monitor
.\venv\Scripts\activate
python scripts/simulate_bruteforce.py --attempts 6
```

It refuses to run against anything except `127.0.0.1` / `localhost`.

---

## 4. Accounts and resetting the data

| Account | Password | Role | How it is created |
|---|---|---|---|
| `admin` | the `ADMIN_PASSWORD` in your `.env` | admin | `python scripts/seed_admin.py` |
| any name | your choice | user | the **Register** page |

**Start from a clean database** (deletes users, logs, alerts, blocks, then
re-creates the admin from `.env`):

```powershell
python scripts/reset_db.py --yes
```

**Unblock yourself from the command line** if you locked out `127.0.0.1`:

```powershell
python -c "from app import create_app; from modules import monitoring; a=create_app(); c=a.app_context(); c.push(); print('removed', monitoring.unblock_ip('127.0.0.1')); c.pop()"
```

---

## 5. Architecture

Three layers, deliberately simple:

- **Presentation** — Jinja templates + one CSS file + small vanilla JS.
- **Application** — Flask blueprints (`auth`, `dashboard`, `admin`).
- **Data / rules** — `database.py` (SQL), and the `modules/` logic files.

```mermaid
flowchart LR
    subgraph Client["Browser"]
        U1["Login / Register form"]
        U2["Admin pages + Chart.js"]
    end

    subgraph Flask["Flask application (app.py factory)"]
        SEC["CSRFProtect + security headers"]
        AUTH["auth blueprint<br/>register · login · logout"]
        DASH["dashboard blueprint<br/>page + 3 JSON APIs"]
        ADMIN["admin blueprint<br/>logs · alerts · blocked · users"]
    end

    subgraph Logic["modules/"]
        MON["monitoring.py<br/>log attempts · IP blocks"]
        DET["detection.py<br/>rules R1-R6"]
        ALR["alerts.py<br/>create · resolve · count"]
    end

    DB[("SQLite<br/>instance/security.db")]

    U1 --> SEC --> AUTH
    U2 --> SEC --> DASH
    U2 --> SEC --> ADMIN
    AUTH --> MON
    AUTH --> DET
    DET --> MON
    DET --> ALR
    ADMIN --> MON
    ADMIN --> ALR
    DASH --> MON
    DASH --> ALR
    MON --> DB
    ALR --> DB
    ADMIN --> DB
    DASH --> DB
```

**Why a factory (`create_app`) instead of a global `app`?** So every test can
build its own app with its own temporary database and its own config. No test
can touch your real `instance/security.db`.

---

## 6. Workflow diagrams

### 6.1 One login attempt, end to end

```mermaid
sequenceDiagram
    participant B as Browser
    participant F as Flask (auth.py)
    participant M as monitoring.py
    participant D as detection.py
    participant A as alerts.py
    participant DB as SQLite

    B->>F: POST /login (form + CSRF token)
    F->>F: CSRF check (Flask-WTF)
    F->>M: get_client_ip()
    M-->>F: 127.0.0.1
    F->>M: active_block(ip)?
    alt IP is blocked
        M-->>F: block row
        F->>M: record_attempt(reason=ip_blocked)
        F-->>B: 429 Too Many Requests + Retry-After
    else not blocked
        F->>DB: SELECT user WHERE username = ?
        F->>F: bcrypt.checkpw(password, hash)
        alt password wrong
            F->>M: record_attempt(failed, invalid_password)
            F->>D: evaluate_failed_login(user, ip)
            D->>DB: count recent failures
            D->>A: create alert (with cooldown)
            D->>M: block_ip(300s) when threshold reached
            F-->>B: 200 "Invalid username or password."
        else password correct
            F->>M: record_attempt(success)
            F->>D: evaluate_successful_login() (unusual hours)
            F->>F: session.clear() then set user_id / role
            F-->>B: 302 redirect to /
        end
    end
```

### 6.2 Detection decision flow

```mermaid
flowchart TD
    A["Failed login recorded"] --> B["R1: failures from this IP<br/>in last 60 s &ge; 5 ?"]
    B -->|yes| B1["Alert: brute_force (High)<br/>block IP for 300 s"]
    B -->|no| C["R2: failures in last 300 s &ge; 10 ?"]
    B1 --> C
    C -->|yes| C1["Alert: rapid_failure_burst (Medium)"]
    C -->|no| D["R3: distinct usernames from this IP<br/>in 300 s &ge; 5 ?"]
    C1 --> D
    D -->|yes| D1["Alert: username_spray (High)"]
    D -->|no| E["R4: failures for this username<br/>from this IP &ge; 3 ?"]
    D1 --> E
    E -->|yes| E1["Alert: repeated_failures (Low)"]
    E -->|no| F["R5: this IP already produced<br/>&ge; 3 alerts in 24 h ?"]
    E1 --> F
    F -->|yes| F1["Alert: repeat_offender (Medium)"]
    F -->|no| G["Cooldown check:<br/>same alert+IP in last 600 s ?"]
    F1 --> G
    G -->|suppressed| H["No new row"]
    G -->|allowed| I["INSERT INTO security_alerts"]
```

### 6.3 Database relationships

```mermaid
erDiagram
    USERS {
        int id PK
        text username UK
        text email UK
        text password_hash
        text role "user | admin"
        text created_at
    }
    LOGIN_LOGS {
        int id PK
        text username "no FK: unknown users are logged too"
        text ip_address
        text timestamp
        text status "success | failed"
        text failure_reason
    }
    SECURITY_ALERTS {
        int id PK
        text alert_type
        text username
        text ip_address
        text severity "Low | Medium | High"
        text description
        text timestamp
        text status "Open | Resolved"
    }
    BLOCKED_IPS {
        int id PK
        text ip_address
        text blocked_at
        text expires_at
        text reason
    }
```

`login_logs.username` is intentionally **not** a foreign key: we must be able to
record attempts against usernames that do not exist (that is what an attacker
tries first). Deleting a user therefore keeps their history.

---

## 7. File-by-file explanation

```
secure_login_monitor/
├── app.py                  application factory, headers, errors, nav, filters
├── config.py               development / production / testing settings
├── database.py             schema, connections, parameterized query helpers
├── requirements.txt        pinned dependencies
├── pytest.ini              test discovery settings
├── .env.example            template for secrets (real .env is gitignored)
├── .gitignore              keeps .env, venv/, instance/ out of git
├── .gitattributes          normalizes line endings
├── README.md               this file
├── modules/
│   ├── auth.py             register · login · logout · bcrypt · decorators
│   ├── monitoring.py       attempt logging, IP detection, block management
│   ├── detection.py        the six rules (R1-R6)
│   ├── alerts.py           alert creation, dedup cooldown, resolve
│   ├── dashboard.py        dashboard page + three JSON APIs
│   └── views.py            logs · alerts · blocked IPs · users pages
├── templates/              base + 9 pages (Jinja2, autoescaped)
├── static/css/style.css    one stylesheet, dark navy + cyan theme
├── static/js/app.js        flash dismiss, strength meter, confirm dialogs
├── static/js/dashboard.js  polling + Chart.js rendering
├── static/js/chart.umd.min.js  Chart.js 4.4.1, vendored (no CDN)
├── static/images/favicon.svg
├── scripts/
│   ├── seed_admin.py       create the admin from .env
│   ├── simulate_bruteforce.py  local-only attack simulator
│   └── reset_db.py         wipe + recreate + reseed
├── tests/                  conftest + 4 suites (121 tests)
├── screenshots/            images used by this README
└── instance/security.db    created at runtime, gitignored
```

| File | What it does | Why it exists |
|---|---|---|
| `app.py` | Builds the app: loads config, initialises the DB, enables CSRF, registers blueprints, adds security headers, defines error pages, builds the sidebar, adds the `localtime` filter. | One obvious entry point; tests call `create_app()` with overrides. |
| `config.py` | Reads every setting from environment variables; defines `DevelopmentConfig`, `ProductionConfig`, `TestingConfig`. | No secret or threshold is hard-coded; the same code runs everywhere. |
| `database.py` | The four `CREATE TABLE` statements, indexes, `connect()`, `get_db()`, and helpers like `create_user`. | All SQL lives in one place and every query uses `?` placeholders. |
| `modules/auth.py` | Password hashing, password policy, registration/login/logout forms, session start, `@login_required`, `@admin_required`. | The security-critical code is isolated and heavily tested. |
| `modules/monitoring.py` | `record_attempt()`, `get_client_ip()`, failure counters, `block_ip()` / `unblock_ip()` / `active_block()`. | Separates "what happened" from "what to do about it". |
| `modules/detection.py` | R1-R6, `human_duration()`, `label_for()`. | The rules are readable `if` statements a lecturer can audit. |
| `modules/alerts.py` | `create_alert()`, `create_alert_once()` (cooldown), counting, `resolve_alert()`. | Keeps alert noise under control. |
| `modules/dashboard.py` | Stats, hourly buckets, alert distribution, the page and three JSON endpoints. | The browser polls these instead of reloading the page. |
| `modules/views.py` | Logs (filters + pagination), alerts (resolve), blocked IPs (unblock/manual block), users (role/delete). | All admin actions in one guarded blueprint. |
| `templates/base.html` | Sidebar shell when logged in, centered card when not; flash messages; CSRF token in the logout form. | Consistent layout; one place to change navigation. |
| `static/js/dashboard.js` | `fetch()` the three APIs every 5 s, update cards, charts and the recent-alerts table; pause when the tab is hidden. | "Real-time" without WebSockets or extra services. |
| `scripts/simulate_bruteforce.py` | Sends wrong passwords from a local client, then the correct one, then reads the DB. | Repeatable, safe attack demonstration. |
| `tests/*` | 121 tests across auth, detection, pages and security. | Proves each requirement instead of claiming it. |

---

## 8. Database schema

```sql
CREATE TABLE users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE,
    email         TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user','admin')),
    created_at    TEXT NOT NULL
);

CREATE TABLE login_logs (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    username       TEXT NOT NULL,
    ip_address     TEXT NOT NULL,
    timestamp      TEXT NOT NULL,
    status         TEXT NOT NULL CHECK (status IN ('success','failed')),
    failure_reason TEXT
);

CREATE TABLE security_alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_type  TEXT NOT NULL,
    username    TEXT,
    ip_address  TEXT,
    severity    TEXT NOT NULL CHECK (severity IN ('Low','Medium','High')),
    description TEXT,
    timestamp   TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'Open' CHECK (status IN ('Open','Resolved'))
);

CREATE TABLE blocked_ips (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address TEXT NOT NULL,
    blocked_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    reason     TEXT
);
```

Indexes exist on `login_logs(ip_address, timestamp)`,
`login_logs(username, timestamp)`, `login_logs(status)`,
`security_alerts(status)`, `security_alerts(ip_address)`,
`blocked_ips(ip_address)` and `blocked_ips(expires_at)` — the exact columns the
dashboard and the rules query.

**Timestamps are stored in UTC** in the sortable text format
`YYYY-MM-DD HH:MM:SS`. That format sorts alphabetically in the same order it
sorts chronologically, so `timestamp >= ?` works as a time comparison. The
`localtime` template filter converts to the viewer's time zone for display.

`failure_reason` values: `unknown_username`, `invalid_password`,
`missing_fields`, `ip_blocked`.

---

## 9. Detection rules (rule-based, not AI)

All thresholds come from `.env` / `config.py`.

| ID | Alert type | Severity | Condition | Side effect |
|---|---|---|---|---|
| R1 | `brute_force` | **High** | ≥ `BRUTE_FORCE_MAX_ATTEMPTS` (5) failures from one IP within `BRUTE_FORCE_WINDOW_SECONDS` (60) | **Blocks the IP** for `BRUTE_FORCE_BLOCK_SECONDS` (300) |
| R2 | `rapid_failure_burst` | Medium | ≥ `ALERT_BURST_ATTEMPTS` (10) failures within `ALERT_BURST_WINDOW_SECONDS` (300) | alert only |
| R3 | `username_spray` | **High** | one IP failed against ≥ `ANOMALY_DISTINCT_USERNAME_THRESHOLD` (5) different usernames within 300 s | alert only |
| R4 | `repeated_failures` | Low | ≥ `ALERT_REPEAT_ATTEMPTS` (3) failures for the same username from the same IP within 60 s | alert only |
| R5 | `repeat_offender` | Medium | that IP already produced ≥ `ALERT_REPEAT_OFFENDER_COUNT` (3) alerts in the last 24 h | alert only |
| R6 | `unusual_hours` | Low | successful login outside `ANOMALY_BUSINESS_START_HOUR`-`ANOMALY_BUSINESS_END_HOUR` (06:00-22:00) local time | alert only |

### Edge cases and how they are handled

| Edge case | Behaviour | Test |
|---|---|---|
| 4 failures (one below threshold) | no block, no R1 alert | `test_four_failures_do_not_block` |
| Failure **just outside** the window (61 s old) | not counted | `test_attempt_just_outside_window_is_ignored` |
| Failure **just inside** the window (59 s old) | counted | `test_attempt_just_inside_window_is_counted` |
| Successful login after failures | counter restarts (only failures **after** the last success count) | `test_successful_login_resets_failure_counter` |
| Block expires | `expires_at` in the past → not blocked, no admin action needed | `test_block_expires_automatically` |
| Repeated detection while blocked | existing block reused, no duplicate rows | `test_block_is_not_duplicated_by_repeated_detection` |
| Attack continues for minutes | alert cooldown (600 s) prevents hundreds of identical rows | `test_alert_cooldown_suppresses_duplicates` |
| Blocked user keeps trying | attempts logged with `ip_blocked`, but **excluded from the counters** so the window can drain | `test_blocked_attempt_is_audited_with_reason` |
| Legitimate user locked out | never permanent: max block is the configured duration; admin can unblock instantly | `test_login_allowed_again_after_manual_unblock` |

---

## 10. Security measures

| Control | Where | Why |
|---|---|---|
| **bcrypt** hashing, cost 12 | `auth.hash_password` | Slow by design + unique salt per password, so a stolen database is expensive to crack. |
| Generic login error | `auth.login` | "Invalid username or password" never reveals whether an account exists. |
| Dummy bcrypt check for unknown users | `auth.login` | Equalises response time so timing does not leak account existence either. |
| Session cleared before login | `auth.start_session` | Prevents **session fixation**. |
| `HttpOnly`, `SameSite=Lax`, `Secure` (prod) cookies | `config.py` | XSS cannot read the cookie; cross-site form posts do not carry it. |
| CSRF token on every form | Flask-WTF + `csrf_token()` | A third-party page cannot submit our forms. |
| Server-side validation | `auth.RegisterForm` | Client-side checks (JS) are convenience only. |
| Parameterized SQL | `database.py`, `views.py` | `?` placeholders make injection impossible, even in the dynamic log filters. |
| Role-based access control | `@admin_required` + blueprint guards | Normal users get **403** on pages *and* JSON APIs. |
| `SECRET_KEY` from environment | `config.py` | A hard-coded key would let anyone forge session cookies. |
| No secrets in logs | `monitoring`, `detection` | Only usernames, IPs and rule names are logged — never passwords or tokens. |
| Autoescaping templates | Jinja2 default | `{{ value }}` escapes HTML; we never apply the `safe` filter to user data. |
| Security headers | `app.after_request` | `CSP`, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`. |
| No caching of private pages | `app.after_request` | `Cache-Control: no-store` stops the Back button showing another user's dashboard. |
| Temporary, expiring blocks | `blocked_ips.expires_at` | A legitimate user can never be locked out permanently. |
| Open-redirect protection | `auth._safe_next` | `?next=` only accepts internal paths. |
| Password length cap 72 bytes | `auth.password_problems` | bcrypt silently truncates beyond 72 bytes; we reject instead. |
| Vendored Chart.js | `static/js/` | No CDN means the strict CSP `script-src 'self'` still holds, and the demo works offline. |

---

## 11. Development vs production configuration

`config.py` defines three profiles; `FLASK_ENV` selects one.

| Setting | Development | Production | Testing |
|---|---|---|---|
| `DEBUG` | `True` (auto-reload) | `False` | `False` |
| `SECRET_KEY` | from `.env`, else a warning fallback | **required**, app refuses to start without it | fixed dummy |
| `SESSION_COOKIE_SECURE` | `False` (plain HTTP) | **must be `True`** (HTTPS only), enforced at startup | `False` |
| CSRF | on | on (+ `WTF_CSRF_SSL_STRICT`) | **off** (tests post forms directly) |
| Database | `instance/security.db` | same path, different file on the server | `instance/test_security.db` + per-test temp DB |
| Server | `flask run` / `python app.py` | a WSGI server (e.g. `waitress-serve --port=8000 app:app`) | pytest test client |
| Error output | traceback in console | generic error page, details only in server logs | assertions |
| bcrypt cost | 12 | 12 | 4 (fast tests) |

### Why the difference matters

- `DEBUG=True` in production would expose the Werkzeug debugger, which allows
  **remote code execution** in a browser. It is hard-off in `ProductionConfig`.
- A `Secure` cookie is only sent over HTTPS, so it must be off for
  `http://127.0.0.1` and on behind TLS.
- The testing profile turns CSRF *off* so tests can post plain forms; the
  dedicated `csrf_client` fixture turns it back **on** to prove the protection
  actually works.

### Running in production mode locally

```powershell
$env:FLASK_ENV = "production"
$env:SESSION_COOKIE_SECURE = "1"
$env:SECRET_KEY = "<your 64-char key>"
python app.py     # will refuse to start without the key / secure cookie
```

The app deliberately **crashes on purpose** if those two conditions are not met —
failing loudly is safer than running insecurely.

---

## 12. X-Forwarded-For: how it should and should not be trusted

`X-Forwarded-For` (XFF) is **just an HTTP header**. Any client can send:

```
X-Forwarded-For: 8.8.8.8
```

and claim to be someone else. If the app blindly trusted it, an attacker could
evade the brute-force rule by sending a different fake IP on every attempt, and
could also frame an innocent IP.

**Our default (`TRUST_PROXY_HEADERS=0`):** the app uses
`request.remote_addr`, the real TCP peer address, which a direct client cannot
spoof. This is correct for local development and for a directly exposed app.

**When behind a reverse proxy** (nginx, IIS ARR, Cloudflare), `remote_addr`
becomes the *proxy's* address, so every user would look like one IP. Then:

1. Configure the proxy to **overwrite** the header, e.g. nginx:
   `proxy_set_header X-Forwarded-For $remote_addr;`
   (note: `$remote_addr`, not `$proxy_add_x_forwarded_for`, which appends).
2. Set `TRUST_PROXY_HEADERS=1` in `.env` and **restrict access to the proxy**
   (firewall the app port so only the proxy can reach it).
3. Only then read the left-most XFF value, which is exactly what
   `monitoring.get_client_ip()` does.

**Never** enable `TRUST_PROXY_HEADERS` on a directly reachable server — that
hands the attacker control of the value written into `login_logs` and used for
blocking.

Two tests prove both halves:
`test_x_forwarded_for_is_ignored_by_default` and
`test_x_forwarded_for_is_used_when_trusted`.

---

## 13. Testing

```powershell
.\venv\Scripts\activate
python -m pytest              # all 121 tests
python -m pytest -v           # per-test names
python -m pytest tests/test_detection.py -v
```

Current status:

```
121 passed in 37.30s
```

| Suite | Tests | Covers |
|---|---|---|
| `tests/test_auth.py` | 29 | registration, bcrypt, duplicates, password policy, login/logout, sessions, cookie flags, CSRF |
| `tests/test_detection.py` | 18 | R1-R6, window edges, success reset, expiry, dedup, 429 path, audit rows |
| `tests/test_pages.py` | 36 | RBAC (403/302), every page and API, filters, pagination, resolve, block/unblock, roles |
| `tests/test_security.py` | 38 | SQL injection, XSS, CSRF on 6 endpoints, session tampering/fixation, open redirect, headers, XFF, bcrypt limit |

Every test builds a fresh temporary database (`tests/conftest.py`), so tests
never touch `instance/security.db` and never interfere with each other.

---

## 14. Test cases with expected output

| ID | Area | Action | Expected result | Status |
|---|---|---|---|---|
| TC-01 | Register | valid username/email/password | 302 → `/login`; row in `users`; hash starts `$2b$12$`; not plaintext | ✅ |
| TC-02 | Register | duplicate username (`STUDENT` vs `student`) | 200; "That username is already taken." | ✅ |
| TC-03 | Register | duplicate email, different case | 200; "That email is already registered." | ✅ |
| TC-04 | Register | password `abc` | 200; "Password must be at least 8 characters long." | ✅ |
| TC-05 | Register | password without a special character | 200; "…special character" | ✅ |
| TC-06 | Register | password `Password123!` | 200; "That password is too common." | ✅ |
| TC-07 | Register | password containing the username | 200; "must not contain your username" | ✅ |
| TC-08 | Register | username `1student` / `st udent` / 33 chars | 200; "Username must be 3-32 characters…" | ✅ |
| TC-09 | Register | 80-byte password | 200; "at most 72 bytes (bcrypt limit)" | ✅ |
| TC-10 | Login | correct credentials | 302 → `/`; session has `user_id`, `username`, `role` | ✅ |
| TC-11 | Login | wrong password | 200; "Invalid username or password."; no session | ✅ |
| TC-12 | Login | username that does not exist | 200; **identical** message | ✅ |
| TC-13 | Login | username `' OR '1'='1` | 200; still rejected; no SQL error | ✅ |
| TC-14 | Login | `?next=//evil.example` + correct login | 302 → `/` (never to evil.example) | ✅ |
| TC-15 | Login | POST with no CSRF token | 400; "Security check failed" | ✅ |
| TC-16 | Session | tampered cookie value | 302 → `/login` (treated as anonymous) | ✅ |
| TC-17 | Session | cookie before vs after login | values differ (fixation defence) | ✅ |
| TC-18 | Cookie | inspect `Set-Cookie` | contains `HttpOnly` and `SameSite=Lax` | ✅ |
| TC-19 | Logout | POST `/logout` | 302 → `/login`; session empty | ✅ |
| TC-20 | Det. R1 | 4 failures in 60 s | no block, no `brute_force` alert | ✅ |
| TC-21 | Det. R1 | 5 failures in 60 s | High `brute_force` alert + block ≈ 300 s | ✅ |
| TC-22 | Det. R1 | failure 61 s old | not counted | ✅ |
| TC-23 | Det. R1 | failure 59 s old | counted | ✅ |
| TC-24 | Det. R1 | 4 fail → success → 4 fail | no block (counter reset) | ✅ |
| TC-25 | Det. R1 | block 301 s later | expired automatically | ✅ |
| TC-26 | Det. R1 | blocked IP + **correct** password | 429 + `Retry-After`; login refused | ✅ |
| TC-27 | Det. R2 | 10 failures over 4 min | Medium `rapid_failure_burst` | ✅ |
| TC-28 | Det. R3 | 5 usernames from one IP | High `username_spray` | ✅ |
| TC-29 | Det. R4 | 3 failures, one username | Low `repeated_failures` | ✅ |
| TC-30 | Det. R5 | 3 earlier alerts from that IP | Medium `repeat_offender` | ✅ |
| TC-31 | Det. R6 | successful login at 03:00 local | Low `unusual_hours` | ✅ |
| TC-32 | Det. | same alert twice within 600 s | only one row created | ✅ |
| TC-33 | RBAC | normal user → `/dashboard`, `/logs`, `/alerts`, `/blocked-ips`, `/users` | 403 each | ✅ |
| TC-34 | RBAC | normal user → all three `/api/dashboard/*` | 403 each | ✅ |
| TC-35 | RBAC | normal user POST `/users/1/role` | 403; role unchanged | ✅ |
| TC-36 | RBAC | anonymous → `/dashboard` | 302 → `/login?next=/dashboard` | ✅ |
| TC-37 | Dashboard | admin GET `/dashboard` | 200; 6 stat cards; 3 canvases | ✅ |
| TC-38 | Dashboard | watch server log 15 s | `/api/dashboard/*` requested every 5 s | ✅ |
| TC-39 | Logs | 30 rows inserted | "30 attempts found"; 25 per page; page 2 has 5 | ✅ |
| TC-40 | Logs | `?status=failed` | only failed rows | ✅ |
| TC-41 | Logs | `?username=%' OR 1=1 --` | "0 attempts found" (literal text, no injection) | ✅ |
| TC-42 | Logs | `date_from`/`date_to` in 2999 | 0 rows | ✅ |
| TC-43 | Alerts | POST resolve on an Open alert | 302; status becomes `Resolved` | ✅ |
| TC-44 | Alerts | resolve unknown id | 404 | ✅ |
| TC-45 | Blocked | manual block `203.0.113.77` 10 min | row created; listed as active | ✅ |
| TC-46 | Blocked | unblock that row | removed; "No IP is currently blocked." | ✅ |
| TC-47 | Blocked | manual block `not-an-ip` | error flash; nothing inserted | ✅ |
| TC-48 | Users | promote normal user | role becomes `admin` | ✅ |
| TC-49 | Users | change own role | refused; stays admin | ✅ |
| TC-50 | Users | delete own account | refused | ✅ |
| TC-51 | Users | delete another user | user gone, their `login_logs` stay | ✅ |
| TC-52 | XSS | username `<script>alert(1)</script>` inserted | rendered as `&lt;script&gt;`; raw tag absent | ✅ |
| TC-53 | XSS | alert description `<img onerror=…>` | escaped in `/alerts` | ✅ |
| TC-54 | Headers | GET `/login` | `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, CSP present | ✅ |
| TC-55 | Cache | admin GET `/dashboard` | `Cache-Control: no-store` | ✅ |
| TC-56 | Proxy | XFF `1.2.3.4` with default config | logged IP stays `127.0.0.1` | ✅ |
| TC-57 | Proxy | XFF `1.2.3.4` with `TRUST_PROXY_HEADERS=1` | logged IP becomes `1.2.3.4` | ✅ |
| TC-58 | Audit | every attempt | row in `login_logs`; no password text anywhere in the row | ✅ |

Reproduce them all with `python -m pytest -v`.

---

## 15. Demo script for the presentation

Total time ≈ 10 minutes. Keep two PowerShell windows open: **server** and
**commands**.

### Setup (before the panel arrives)

```powershell
# terminal 1
cd C:\Users\hibrid\Documents\Gpro\secure_login_monitor
.\venv\Scripts\activate
python scripts/reset_db.py --yes
python app.py
```

Have the browser open at <http://127.0.0.1:5000>.

### Step 1 — Show secure registration (1 min)

1. Click **Create one** → fill `alice`, `alice@example.local`, `Alice#2026Pass`.
2. Say: *"The password never leaves this form in plain text; it is bcrypt-hashed
   server-side with cost 12."*
3. Submit → you land on the login page with "Account created."

### Step 2 — Show a failed login does not leak anything (1 min)

1. Login as `alice` with a wrong password → **"Invalid username or password."**
2. Login as `nobody_at_all` with the same wrong password → **the same message**.
3. Say: *"Same text, and the response time is equalised by a dummy bcrypt check,
   so an attacker cannot enumerate accounts."*

### Step 3 — Log in as admin and tour the dashboard (2 min)

1. Login `admin` / your `ADMIN_PASSWORD`.
2. Point at the six stat cards and the three charts.
3. Say: *"Detection is rule-based — these are fixed thresholds from `.env`, not
   machine learning."*
4. Note the **live** dot: the page polls three JSON APIs every 5 seconds without
   a reload.

### Step 4 — Simulate a brute-force attack (2 min)

In the second terminal:

```powershell
python scripts/simulate_bruteforce.py --attempts 6
```

Narrate the output: attempts 1-5 return 200 with the generic message, attempt 6
returns **429**, and even the *correct* password is refused.

Switch to the browser (no reload — the dashboard is polling) and show:

- **Blocked IPs now** incremented,
- the **High** `brute_force` alert at the top of *Recent alerts*,
- **Security Alerts** page with the full description,
- **Blocked IPs** page with the countdown.

### Step 5 — Prove the block is temporary (1 min)

Say: *"The block stores `expires_at`. No cron job, no permanent lockout."*
Either wait for expiry or show the row:

```powershell
python -c "from app import create_app; from modules import monitoring; a=create_app(); c=a.app_context(); c.push(); print([dict(r) for r in monitoring.active_blocks()]); c.pop()"
```

### Step 6 — Show anomaly rules (1 min)

```powershell
python scripts/simulate_bruteforce.py --spray --attempts 6
```

Point at the **High** `username_spray` alert: *"One IP, many usernames — this is
credential spraying, and it is a different rule from brute force."*

### Step 7 — Audit log and role-based access (1 min)

1. **Login Logs** → filter by `status=failed` → say: *"Every attempt, with IP and
   reason, filterable and paginated."*
2. Log out, log in as `alice`, and try to open `/dashboard` directly → **403**.
   Say: *"Access control is enforced on the server, not by hiding the link."*

### Step 8 — Close with the safety story (30 s)

*"Passwords are bcrypt, sessions are HttpOnly + SameSite, every form has a CSRF
token, every query is parameterized, and 121 automated tests cover all of it."*

### If something goes wrong during the demo

| Symptom | Fix |
|---|---|
| 429 on every login | you attacked your own IP — `python scripts/simulate_bruteforce.py --cleanup` |
| Port 5000 busy | `python app.py` on another port: `$env:PORT=5001; python app.py` |
| Dashboard empty | run the simulator once, or `python scripts/reset_db.py --yes` and re-register |
| Wrong admin password | re-run `python scripts/seed_admin.py --reset-password` |

---

## 16. Viva questions and answers

### Passwords and hashing

**Q1. Why bcrypt instead of SHA-256?**
SHA-256 is designed to be *fast*; a GPU tries billions per second, so leaked
hashes fall quickly (and identical passwords give identical hashes, which is
why rainbow tables work). bcrypt is deliberately slow, has a tunable cost
factor (we use 12 ≈ 0.25 s), and embeds a random salt in every hash, so the
same password produces different hashes and precomputed tables are useless.

**Q2. Where is the salt stored?**
Inside the bcrypt string itself (`$2b$12$<salt><hash>`). No separate column is
needed; `bcrypt.checkpw` reads it back.

**Q3. What does the `12` mean?**
The work factor: cost 12 = 2¹² key-expansion rounds. Each +1 doubles the work
for both attacker and server. 12 is a reasonable balance on a laptop.

**Q4. Why is the password length capped at 72 bytes?**
bcrypt only uses the first 72 bytes; anything longer is silently ignored, so
two different long passwords could be equivalent. We reject such passwords
explicitly instead of letting users think they are protected.

**Q5. Are passwords stored anywhere in plain text?**
No. The form value goes straight into `bcrypt.hashpw`; only the hash is
inserted. Tests assert that neither the database rows nor the HTML contain the
password string.

### Sessions, cookies, CSRF

**Q6. How does CSRF work, and how do you stop it?**
A malicious site can make your browser POST to our app; the browser
automatically attaches your session cookie, so the request looks authenticated.
Defence: every form includes a random token bound to the user's session.
Flask-WTF checks it on every POST and returns 400 if it is missing or wrong —
an external site cannot read the token because of the same-origin policy.
`SameSite=Lax` is the second layer.

**Q7. What is session fixation and how is it prevented?**
An attacker who can preset a session id could share it with the victim and
hijack the account after login. `session.clear()` runs before we store the user,
so a brand-new session is issued at login (a test compares the cookie value
before and after).

**Q8. Why is the cookie `HttpOnly` and `SameSite=Lax`?**
`HttpOnly` stops JavaScript from reading the cookie, so an XSS bug cannot steal
the session. `SameSite=Lax` stops the cookie from being sent on most cross-site
requests, which blocks the classic CSRF form post even without a token.

**Q9. Why `Secure` only in production?**
`Secure` cookies are only sent over HTTPS. Locally we use `http://127.0.0.1`,
so it would break. Production refuses to start unless it is enabled.

**Q10. How are roles enforced?**
`role` lives in the server-side session *and* is re-read from the database on
each request (`current_user()`). Admin blueprints have a `before_request` guard
that aborts with 403 for non-admins — the UI hiding links is cosmetic only.

### Detection

**Q11. Why rule-based instead of machine learning?**
The course needs explainable, deterministic behaviour: every alert can be traced
to one readable `if`. Rules need no training data, no model files and no false
"black box" explanations; the thresholds are also tunable by the admin. ML would
be the next step for unknown patterns (see Q26).

**Q12. Walk me through the brute-force rule.**
On every failed attempt we count failures from that IP in the last 60 s. At 5 or
more we write a High alert and insert a `blocked_ips` row valid for 300 s. The
count is `timestamp >= now - 60 s`, excluding rows whose reason is `ip_blocked`
so a blocked attacker cannot keep extending the window.

**Q13. What happens if an attacker changes IP?**
Each IP has its own counter, so a distributed attack spreads the counts and may
stay under the threshold — that is an acknowledged limitation (Q22, Q26).

**Q14. How do you avoid a legitimate user being locked out forever?**
Blocks always carry `expires_at`; `active_block()` only returns rows where it is
still in the future, so expiry needs no background job. The maximum is the
configured duration, and an admin can unblock instantly.

**Q15. Why does a successful login reset the counter?**
Because the "failures" before a success are likely typos, not an attack. The
count only includes failures *after* that IP's last success, so 4 typos → login
→ 4 typos does not block anyone.

**Q16. What is the alert cooldown for?**
Without it, a 5-minute attack would insert one identical alert per attempt
(hundreds of rows). `create_alert_once()` suppresses the same alert type for the
same IP within 600 s, while the *block* is still applied — the block is what
stops the attack.

**Q17. Why are blocked attempts logged separately?**
For the audit trail (the admin can see the attacker kept trying), but with
`failure_reason = ip_blocked`, and those rows are excluded from the counters.
Otherwise the counters could never drain and every attempt would re-trigger.

**Q18. What is `unusual_hours` based on?**
The local hour of the successful login versus the configured business window
(06:00-22:00). It is a weak signal on purpose — it produces a **Low** alert, not
a block.

**Q19. How are timestamps handled?**
Stored in UTC as `YYYY-MM-DD HH:MM:SS` (sortable text). Display converts to the
viewer's time zone with the `localtime` filter; date filters convert the chosen
local day into UTC bounds before querying.

### Database and code

**Q20. How is SQL injection prevented?**
Every statement uses `?` placeholders with a parameter tuple, including the
dynamically built log filters (only *clauses* are concatenated, never values).
Tests fire five classic payloads at login, registration and the filters.

**Q21. Why no ORM?**
The course requires demonstrating raw SQL and parameterized queries; sqlite3 is
in the standard library, so there is no extra dependency, and every query is
visible in `database.py`.

**Q22. Why is `login_logs.username` not a foreign key?**
Because we must log attempts for usernames that do not exist. A foreign key would
reject the very rows that prove an attack.

**Q23. How do you know the tests are meaningful?**
121 tests, all asserting observable behaviour (HTTP status, DB rows, rendered
HTML), including edge cases that a naive implementation gets wrong (61 s vs
59 s window boundary, block expiry, duplicate alerts, identical error messages).

### Design and operations

**Q24. Why is Chart.js served locally instead of a CDN?**
The Content-Security-Policy only allows `script-src 'self'`. A CDN would be
blocked, would leak the fact that the dashboard is open, and would break the demo
without internet. Vendoring it keeps the CSP strict.

**Q25. Why does the dashboard poll instead of using WebSockets?**
Polling every 5 s is a few lines of `fetch`, needs no extra server, and is more
than fast enough for a dashboard. It also pauses when the tab is hidden.

**Q26. How would you improve this project?**
See section 18 — the top three are Redis-backed counters for multiple servers,
per-account lockout with exponential backoff, and MFA.

**Q27. What are the limitations of rule-based detection?**
See section 17 — thresholds are guesses, one IP can evade by rotating addresses,
NAT and proxies merge users, and genuinely novel behaviour is invisible to fixed
rules.

**Q28. Is this production ready?**
No, and the README says so: SQLite, Flask's development server, no HTTPS, no
MFA, no alerting channel. What *is* production-grade is the security baseline:
bcrypt, CSRF, parameterized SQL, RBAC, CSP, expiring blocks and a test suite.

---

## 17. Limitations

1. **Rules are guesses.** 5-in-60s may be too strict for a shared office or too
   loose for a slow attacker. Everything is tunable, but tuning is manual.
2. **Single-server counters.** Failures are counted in SQLite on one host. Two
   app servers would each see a fraction of the attempts.
3. **IP identity is fragile.** NAT puts many users behind one IP (false
   positives), and an attacker with a pool of addresses (or IPv6 space) can stay
   under every per-IP threshold.
4. **No defence against slow, distributed attacks** ("low and slow" password
   spraying over many IPs).
5. **SQLite concurrency.** Fine for a course demo and a small team; write-heavy
   production use needs a real RDBMS.
6. **No MFA, no password reset, no email verification.** A stolen password is
   enough to log in.
7. **Time zones.** "Unusual hours" uses the server's local time zone; a
   distributed user base needs per-user time zones.
8. **No integrity protection on the audit log.** An attacker with database
   access could edit `login_logs` without detection.
9. **No notifications.** Alerts are only visible in the dashboard; nobody is
   emailed or paged.
10. **The development server is not production-grade.** Deployment would need
    waitress/gunicorn plus TLS.
11. **Block evasions.** A blocked IP can switch networks; blocks are also not
    shared with a firewall or WAF.
12. **No account lockout.** Deliberate: per-IP blocks plus rate limits avoid
    locking a legitimate user out, but it means one account can be attacked
    slowly from many IPs.

---

## 18. Future work

**Detection**
- Move counters to Redis so several app servers share state.
- Add per-account exponential backoff (1 s, 2 s, 4 s …) alongside the IP block.
- Sliding-window / token-bucket rate limiting instead of fixed windows.
- Detect credential-stuffing by correlating many IPs against one password list.
- Geo-velocity and impossible-travel rules.
- Optional ML anomaly scoring on top of the rules (rules stay the floor).

**Security**
- TOTP multi-factor authentication.
- Password reset with signed, single-use, expiring tokens.
- Email verification and breached-password checks (k-anonymity API).
- Hash-chained audit log (each row stores the hash of the previous row) so
  tampering is detectable.
- Encrypt the database at rest; move secrets to a key vault.
- Add `Content-Security-Policy` violation reporting.

**Operations**
- Ship alerts to a SIEM (JSON export or syslog) and to email/Telegram.
- Alert log retention and archival.
- Structured JSON logging with correlation ids.
- Prometheus metrics endpoint and health/readiness probes.
- Docker image + CI pipeline running pytest on every push.

**Product**
- Analyst role (read-only) between `user` and `admin`.
- CSV/PDF export of the audit log for reports.
- Per-user login history page.
- Dashboard filters (date range, IP, rule) and an "investigate" workflow.

---

## 19. Troubleshooting

| Problem | Cause | Fix |
|---|---|---|
| `ModuleNotFoundError: flask` | venv not activated | `.\venv\Scripts\activate` |
| `running scripts is disabled on this system` | PowerShell execution policy | `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` |
| Port 5000 already in use | old server still running | close it, or `$env:PORT=5001; python app.py` |
| `[ERROR] ADMIN_PASSWORD is not set` | missing `.env` value | add `ADMIN_PASSWORD=...` to `.env` |
| `ADMIN_PASSWORD does not meet the password policy` | password contains the username, or lacks a class | choose e.g. `Project#Guard2026` (not containing "admin") |
| Every login returns 429 | you blocked your own IP by testing | `python scripts/simulate_bruteforce.py --cleanup` |
| Dashboard shows zeros | clean database | run the simulator, or register and log in a few times |
| `database is locked` | two processes writing | close the other process; SQLite serialises writers |
| Nothing reloads when editing Python | `DEBUG` off | keep `FLASK_DEBUG=1` in `.env` |
| Wrong admin password | unknown | `python scripts/seed_admin.py --reset-password` |

---

## 20. Build history

| Commit | Phase | Contents |
|---|---|---|
| `b418a18` | 1 | scaffold, app factory, dev/prod config, venv, hello page |
| `671e893` | 2 | SQLite schema, bcrypt register/login, sessions, CSRF, 29 tests |
| `06b892e` | 3 | login monitoring, rules R1-R6, alerts, auto-expiring blocks, 18 tests |
| `b504e9a` | 4 | dashboard + Chart.js polling, logs, alerts, blocked IPs, users, 36 tests |
| `553c8be` | 5 | local attack simulator, security tests, 38 tests |
| `0df3c61` | 6 | documentation, demo script, viva preparation, database reset script |

**Verification:** `python -m pytest` → **121 passed**.

---

## References

- OWASP Top 10 (2021) — A01 Broken Access Control, A02 Cryptographic Failures,
  A03 Injection, A07 Identification and Authentication Failures.
- OWASP Application Security Verification Standard (ASVS) v4.
- bcrypt paper: Provos & Mazières, *A Future-Adaptable Password Scheme* (1999).
- Flask documentation — sessions, security considerations, `Flask-WTF` CSRF.
- MDN — `Set-Cookie`, `SameSite`, Content Security Policy.
- Chart.js v4 documentation.
