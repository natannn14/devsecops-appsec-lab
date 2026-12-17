"""Semgrep rule tests: each bad line is annotated with the rule that must fire.
Run: semgrep --test --config .semgrep.yml semgrep-tests/
(CI checks the rule ids in the output instead, because `semgrep --test` crashes there.)
The `good` function must produce NO findings.
This file is intentionally vulnerable teaching material; never deploy it.
"""
import hashlib
import os
import pickle
import subprocess

import yaml


def bad(cursor, user_input, cmd, blob, stream):
    # ruleid: sql-string-formatting
    cursor.execute(f"SELECT * FROM users WHERE name = '{user_input}'")
    # ruleid: sql-percent-or-format
    cursor.execute("SELECT * FROM users WHERE name = '%s'" % user_input)
    # ruleid: sql-percent-or-format
    cursor.execute("SELECT * FROM users WHERE name = '{}'".format(user_input))
    # ruleid: shell-true
    subprocess.run(cmd, shell=True)
    # ruleid: os-command
    os.system(cmd)
    # ruleid: unsafe-deserialization
    pickle.loads(blob)
    # ruleid: unsafe-deserialization
    yaml.load(stream)
    # ruleid: weak-hash-via-hashlib-new
    hashlib.new("md5", user_input.encode())
    # ruleid: weak-password-hash
    return hashlib.md5(user_input.encode()).hexdigest()


def good(cursor, user_input, cmd, stream):
    cursor.execute("SELECT * FROM users WHERE name = ?", (user_input,))
    subprocess.run(["echo", cmd])
    yaml.safe_load(stream)
    yaml.load(stream, Loader=yaml.SafeLoader)
    return hashlib.new("sha256", user_input.encode()).hexdigest()
