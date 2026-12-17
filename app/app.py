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


def find_user(conn: sqlite3.Connection, username: str):
    """Parameterized query: user input can never change the SQL shape.

    Deliberately has NO input validation. That keeps this layer testable on its
    own: if validation sat in front of it, a test could pass because the payload
    was rejected early, even if the query itself were built with an f-string.
    """
    cursor = conn.execute(
        "SELECT id, username, password_hash FROM users WHERE username = ?",
        (username,),
    )
    return cursor.fetchone()


def get_user_by_name(conn: sqlite3.Connection, username: str):
    """Defense in depth: reject malformed names, then run the parameterized query."""
    if not validate_username(username):
        return None
    return find_user(conn, username)


def security_headers() -> dict[str, str]:
    return {
        "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    }


def main() -> int:
    # Minimal HTTP server so the container stays up and the Docker
    # HEALTHCHECK probes a real endpoint instead of importing the module.
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"ok" if self.path == "/health" else b"devsecops-appsec-lab"
            self.send_response(200)
            for k, v in security_headers().items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    try:
        port = int(os.environ.get("PORT", "8080"))
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        print("Invalid PORT, falling back to 8080")
        port = 8080
    print(f"devsecops-appsec-lab serving on :{port} env={os.environ.get('APP_ENV', 'lab')}")
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
