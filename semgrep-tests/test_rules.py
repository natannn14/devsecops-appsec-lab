"""Semgrep rule tests: each bad line is annotated with the rule that must fire.
Run: semgrep --test --config .semgrep.yml semgrep-tests/
This file is intentionally vulnerable teaching material; never deploy it.
"""
import hashlib
import subprocess


def bad(cursor, user_input, cmd):
    # ruleid: sql-string-formatting
    cursor.execute(f"SELECT * FROM users WHERE name = '{user_input}'")
    # ruleid: shell-true
    subprocess.run(cmd, shell=True)
    # ruleid: weak-password-hash
    return hashlib.md5(user_input.encode()).hexdigest()
