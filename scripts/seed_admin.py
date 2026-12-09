"""
scripts/seed_admin.py
=====================
Creates the first administrator account.

The password is NEVER written in this file or committed to git: it is read
from the ADMIN_USERNAME / ADMIN_EMAIL / ADMIN_PASSWORD environment variables
(usually supplied by .env).

Usage (from the project root, venv activated):
    python scripts/seed_admin.py                  # create if missing
    python scripts/seed_admin.py --reset-password # force a new hash
"""

from __future__ import annotations

import argparse
import os
import sys

# Make "import config" work no matter where the script is started from.
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import database                      # noqa: E402
from config import get_config        # noqa: E402
from modules.auth import hash_password, password_problems  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create the default admin account.")
    parser.add_argument(
        "--reset-password",
        action="store_true",
        help="Replace the password hash of an existing admin account.",
    )
    args = parser.parse_args(argv)

    config = get_config()
    db_path = config.DATABASE_PATH

    username = os.environ.get("ADMIN_USERNAME", "admin").strip().lower()
    email = os.environ.get("ADMIN_EMAIL", "").strip().lower()
    password = os.environ.get("ADMIN_PASSWORD", "")

    if not email:
        print("[ERROR] ADMIN_EMAIL is not set. Add it to your .env file.", file=sys.stderr)
        return 1
    if not password:
        print(
            "[ERROR] ADMIN_PASSWORD is not set.\n"
            "        Add ADMIN_PASSWORD=... to your .env file (it is gitignored).",
            file=sys.stderr,
        )
        return 1

    problems = password_problems(password, username)
    if problems:
        print("[ERROR] ADMIN_PASSWORD does not meet the password policy:", file=sys.stderr)
        for problem in problems:
            print(f"        - {problem}", file=sys.stderr)
        return 1

    # Create tables if this is a brand-new database.
    database.init_db(db_path)
    conn = database.connect(db_path)
    try:
        existing = database.find_user_by_username(conn, username)

        if existing is not None:
            if not args.reset_password:
                print(f"[INFO] Admin '{username}' already exists (id={existing['id']}).")
                print("       Nothing changed. Use --reset-password to reset the password.")
                return 0
            conn.execute(
                "UPDATE users SET password_hash = ?, role = 'admin' WHERE id = ?",
                (hash_password(password), existing["id"]),
            )
            conn.commit()
            print(f"[OK] Password hash replaced for admin '{username}' (id={existing['id']}).")
            return 0

        if database.email_exists(conn, email):
            print(f"[ERROR] Email '{email}' is already used by another account.", file=sys.stderr)
            return 1

        user_id = database.create_user(conn, username, email, hash_password(password), role="admin")
        conn.commit()
        print(f"[OK] Admin account created (id={user_id}, username={username}, email={email}).")
        print("     Password was read from ADMIN_PASSWORD and stored only as a bcrypt hash.")
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
