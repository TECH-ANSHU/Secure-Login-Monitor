"""
scripts/reset_db.py
===================
Deletes the local SQLite database and recreates it with a fresh admin account.

Useful before a demo or before taking screenshots, so the dashboard starts
from an empty, predictable state.

Usage (venv activated, from the project root):

    python scripts/reset_db.py --yes
"""

from __future__ import annotations

import argparse
import os
import sys

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import database                      # noqa: E402
from config import get_config        # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Reset the local database.")
    parser.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    args = parser.parse_args(argv)

    config = get_config()
    db_path = config.DATABASE_PATH

    print(f"Database: {db_path}")
    if not os.path.exists(db_path):
        print("[INFO] No database file yet - it will be created now.")
    elif not args.yes:
        answer = input("This deletes EVERY user, log, alert and block. Type 'yes' to continue: ")
        if answer.strip().lower() != "yes":
            print("[ABORTED] nothing was deleted.")
            return 1

    # SQLite keeps two side files next to the main database while in WAL mode.
    for suffix in ("", "-wal", "-shm"):
        candidate = db_path + suffix
        if os.path.exists(candidate):
            os.remove(candidate)
            print(f"[OK] removed {os.path.basename(candidate)}")

    database.init_db(db_path)
    print("[OK] fresh schema created")

    # Re-create the admin from .env (same code path as the seed script).
    from scripts.seed_admin import main as seed_main

    return seed_main([])


if __name__ == "__main__":
    raise SystemExit(main())
