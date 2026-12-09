"""
scripts/simulate_bruteforce.py
==============================
Fires a controlled brute-force attack at YOUR OWN local app so you can show
the detection rules working during the viva.

Safety rules baked in:
  * The target must be 127.0.0.1 / localhost / ::1. Anything else is refused.
  * Use your own test account. Never a real third-party account.
  * Only wrong passwords are sent, plus one correct password at the end to
    prove that an active block wins even over valid credentials.

Usage (venv activated, from the project root):

    python scripts/simulate_bruteforce.py
    python scripts/simulate_bruteforce.py --attempts 8 --wait-expiry
    python scripts/simulate_bruteforce.py --spray        # one IP, many usernames
    python scripts/simulate_bruteforce.py --cleanup      # unblock when done

The script uses only the Python standard library (urllib), so it adds no
dependency to requirements.txt.
"""

from __future__ import annotations

import argparse
import http.cookiejar
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
CSRF_RE = re.compile(r'name="csrf_token"[^>]*value="([^"]+)"')
FLASH_RE = re.compile(r'flash flash-(?:error|success|warning|info)">([^<]+)<')
BLOCKED_RE = re.compile(r"Sign-in temporarily blocked")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def assert_local_target(url: str) -> None:
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    if host not in LOCAL_HOSTS:
        sys.exit(
            f"[REFUSED] '{url}' is not a local address.\n"
            "          This simulator may only attack 127.0.0.1 / localhost."
        )


def build_opener() -> urllib.request.OpenerDirector:
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def send(opener, url: str, form: dict | None = None):
    """Return (status, body). HTTP 4xx/5xx are returned, not raised."""
    data = urllib.parse.urlencode(form).encode() if form is not None else None
    request = urllib.request.Request(url, data=data, method="POST" if data else "GET")
    try:
        with opener.open(request, timeout=10) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode("utf-8", "replace")
    except urllib.error.URLError as error:
        sys.exit(
            f"[ERROR] Cannot reach {url}: {error.reason}\n"
            "        Is the Flask server running?  (python app.py)"
        )


def fetch_csrf(opener, url: str) -> str:
    status, body = send(opener, url)
    match = CSRF_RE.search(body)
    if not match:
        sys.exit(f"[ERROR] No CSRF token found on {url} (status {status}).")
    return match.group(1)


def flash_of(body: str) -> str:
    match = FLASH_RE.search(body)
    return match.group(1).strip() if match else ""


# ---------------------------------------------------------------------------
# Simulation steps
# ---------------------------------------------------------------------------
def run(base_url: str, username: str, password: str, attempts: int,
        delay: float, spray: bool) -> dict:
    login_url = base_url.rstrip("/") + "/login"
    opener = build_opener()
    results = {"failures": [], "final_status": None, "final_flash": ""}

    print(f"\n[1] GET {login_url}")
    token = fetch_csrf(opener, login_url)
    print(f"    csrf token acquired ({len(token)} chars)")

    if spray:
        print(f"\n[2] Spraying {attempts} different usernames from one IP")
        for index in range(1, attempts + 1):
            fake_user = f"victim{index}"
            status, body = send(
                opener, login_url,
                {"csrf_token": token, "username": fake_user, "password": "WrongPass1!"},
            )
            print(f"    {index:>2}. user={fake_user:<12} -> HTTP {status}  {flash_of(body)}")
            results["failures"].append(status)
            time.sleep(delay)
    else:
        print(f"\n[2] Sending {attempts} wrong passwords for '{username}'")
        for index in range(1, attempts + 1):
            status, body = send(
                opener, login_url,
                {"csrf_token": token, "username": username, "password": f"WrongPass{index}!"},
            )
            marker = "  <-- blocked" if BLOCKED_RE.search(body) else ""
            print(f"    {index:>2}. wrong password -> HTTP {status}  {flash_of(body)}{marker}")
            results["failures"].append(status)
            time.sleep(delay)

    print(f"\n[3] Trying the CORRECT password for '{username}'")
    status, body = send(
        opener, login_url,
        {"csrf_token": token, "username": username, "password": password},
    )
    results["final_status"] = status
    results["final_flash"] = flash_of(body)
    print(f"    -> HTTP {status}  {results['final_flash'] or '(signed in)'}")

    if status == 429:
        print("    [OK] A blocked IP was refused even with the VALID password.")
    else:
        # 302 is a redirect - urllib follows it, so a successful login often
        # arrives here as 200 with the "Welcome back" flash message.
        print(
            "    [!] The correct password was accepted, so no block is active.\n"
            "        Expected if you raised BRUTE_FORCE_MAX_ATTEMPTS or the block expired."
        )
    return results


def wait_for_expiry(base_url: str, max_wait: int) -> None:
    """Poll GET /login until the block banner disappears."""
    login_url = base_url.rstrip("/") + "/login"
    opener = build_opener()
    started = time.time()
    print("\n[4] Waiting for the block to expire automatically...")
    while time.time() - started < max_wait:
        _, body = send(opener, login_url)
        if not BLOCKED_RE.search(body):
            elapsed = int(time.time() - started)
            print(f"    [OK] Block lifted after ~{elapsed}s (no admin action needed).")
            return
        remaining = max_wait - int(time.time() - started)
        print(f"    ... still blocked (up to {remaining}s left)")
        time.sleep(5)
    print("    [!] Still blocked at the timeout - check BRUTE_FORCE_BLOCK_SECONDS.")


def show_database_state(limit: int = 6) -> None:
    """Read the local SQLite file directly and print what the app recorded."""
    import database
    from config import get_config

    config = get_config()
    conn = database.connect(config.DATABASE_PATH)
    try:
        print("\n--- database state ---")
        print(f"  file: {config.DATABASE_PATH}")

        print("  recent login_logs:")
        for row in conn.execute(
            "SELECT username, ip_address, status, failure_reason FROM login_logs"
            " ORDER BY id DESC LIMIT ?", (limit,)
        ):
            print(
                f"    - {row['username']:<14} {row['ip_address']:<15} "
                f"{row['status']:<8} {row['failure_reason'] or '-'}"
            )

        print("  security_alerts (newest first):")
        rows = conn.execute(
            "SELECT id, alert_type, severity, status FROM security_alerts ORDER BY id DESC LIMIT 5"
        ).fetchall()
        if not rows:
            print("    (none)")
        for row in rows:
            print(
                f"    - #{row['id']} {row['alert_type']:<22} "
                f"{row['severity']:<7} {row['status']}"
            )

        print("  blocked_ips:")
        rows = conn.execute(
            "SELECT ip_address, expires_at FROM blocked_ips ORDER BY id DESC LIMIT 5"
        ).fetchall()
        if not rows:
            print("    (none)")
        for row in rows:
            print(f"    - {row['ip_address']:<15} expires {row['expires_at']} UTC")
    finally:
        conn.close()


def cleanup_unblock() -> None:
    from app import create_app
    from modules import monitoring

    application = create_app()
    with application.app_context():
        removed = monitoring.unblock_ip("127.0.0.1")
    print(f"\n[cleanup] removed {removed} active block(s) for 127.0.0.1")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Simulate a brute-force attack against the LOCAL app only."
    )
    parser.add_argument("--url", default=os.environ.get("SIM_URL", "http://127.0.0.1:5000"))
    parser.add_argument("--username", default=os.environ.get("SIM_USERNAME", "demo_user"))
    parser.add_argument("--password", default=os.environ.get("SIM_PASSWORD", "Str0ng!Pass2026"))
    parser.add_argument("--attempts", type=int, default=6)
    parser.add_argument("--delay", type=float, default=0.3, help="seconds between attempts")
    parser.add_argument("--spray", action="store_true", help="test the username-spraying rule")
    parser.add_argument("--wait-expiry", action="store_true", help="poll until the block lifts")
    parser.add_argument("--max-wait", type=int, default=600)
    parser.add_argument("--cleanup", action="store_true", help="unblock at the end")
    args = parser.parse_args(argv)

    assert_local_target(args.url)

    print("=" * 68)
    print(" Secure Login & Brute-Force Monitor - controlled attack simulation")
    print("=" * 68)
    print(f" Target  : {args.url}   (LOCAL ONLY)")
    print(f" Account : {args.username}")
    print(f" Attempts: {args.attempts}")
    print(" This sends only wrong passwords, then one correct password.")
    print("=" * 68)

    results = run(args.url, args.username, args.password,
                  max(1, args.attempts), args.delay, args.spray)

    if args.wait_expiry:
        wait_for_expiry(args.url, args.max_wait)

    show_database_state()

    blocked = results["final_status"] == 429
    print("\n" + "=" * 68)
    print(f" RESULT: {'[OK] IP blocked (HTTP 429 on a valid password)' if blocked else '[!] Not blocked'}")
    print("=" * 68)
    print(" Open http://127.0.0.1:5000/dashboard as admin to see the alert,")
    print(" the block and the charts update live.")

    if args.cleanup:
        cleanup_unblock()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
