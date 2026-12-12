#!/usr/bin/env python3
"""INTENTIONALLY VULNERABLE EXAMPLE. DO NOT DEPLOY.

Exists only so scripts/security_scan.py and the OWASP mapping have a
real target to flag. The fixed version is app/app.py.
"""

import hashlib
import sqlite3
import subprocess

# Finding: hardcoded secret (fake lab value, not a real credential)
API_KEY = "lab-fake-secret-do-not-use-12345"


def get_user(conn: sqlite3.Connection, username: str):
    # Finding: SQL injection via string formatting
    query = f"SELECT * FROM users WHERE username = '{username}'"
    return conn.execute(query).fetchone()


def hash_password(password: str) -> str:
    # Finding: weak, fast hash for passwords
    return hashlib.md5(password.encode()).hexdigest()


def run_command(user_input: str):
    # Finding: shell injection
    return subprocess.run(f"echo {user_input}", shell=True, capture_output=True)
