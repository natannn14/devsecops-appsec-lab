#!/usr/bin/env python3
"""Secure-by-default demo app logic (stdlib only).

Shows the fixed version of the flaws in examples/vulnerable_app.py:
parameterized SQL, PBKDF2 password hashing, input validation, and
security headers. No hardcoded secrets: configuration comes from the
environment.
"""

import hashlib
import hmac
import os
import re
import sqlite3

# fullmatch, not $: $ also matches before a trailing newline ("admin\n")
USERNAME_RE = re.compile(r"[A-Za-z0-9_.-]{3,32}")
PBKDF2_ITERATIONS = 600_000


def validate_username(username: str) -> bool:
    return bool(USERNAME_RE.fullmatch(username))


def hash_password(password: str, salt: bytes | None = None) -> str:
    if salt is None:
        salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
    )
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iterations, salt_hex, digest_hex = stored.split("$")
        if scheme != "pbkdf2_sha256":
            return False
        if int(iterations) > 2_000_000:
            return False  # refuse absurd work factors from a tampered hash
        candidate = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            bytes.fromhex(salt_hex),
            int(iterations),
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(candidate.hex(), digest_hex)


def get_user_by_name(conn: sqlite3.Connection, username: str):
    """Parameterized query: user input can never change the SQL shape."""
    if not validate_username(username):
        return None
    cursor = conn.execute(
        "SELECT id, username, password_hash FROM users WHERE username = ?",
        (username,),
    )
    return cursor.fetchone()


def security_headers() -> dict[str, str]:
    return {
        "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    }


def main() -> int:
    # Demo entry point for the container image. A real deployment would
    # serve HTTP here; the lab focuses on the security logic above.
    print("devsecops-appsec-lab: secure demo app logic loaded")
    print(f"Environment: {os.environ.get('APP_ENV', 'lab')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
