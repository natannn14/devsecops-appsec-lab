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


TABLE = "users"
PREFIX = "SELECT * FROM users WHERE name = "
TEMPLATE = "SELECT * FROM users WHERE name = '{}'"


def bad(cursor, user_input, cmd, blob, stream):
    # ruleid: sql-string-formatting
    cursor.execute(f"SELECT * FROM users WHERE name = '{user_input}'")
    # ruleid: sql-string-formatting
    cursor.execute("SELECT * FROM users WHERE name = '%s'" % user_input)
    # ruleid: sql-string-formatting
    cursor.execute("SELECT * FROM users WHERE name = '{}'".format(user_input))
    # SQL built first, executed later
    query = f"SELECT * FROM users WHERE name = '{user_input}'"
    # ruleid: sql-string-formatting
    cursor.execute(query)
    query = "SELECT * FROM users WHERE name = '" + user_input + "'"
    # ruleid: sql-string-formatting
    cursor.execute(query)
    # ruleid: sql-string-formatting
    cursor.execute("SELECT * FROM users WHERE name = '" + user_input + "'")
    query = "SELECT * FROM users WHERE name = '" \
        + user_input + "'"
    # ruleid: sql-string-formatting
    cursor.execute(query)
    query = "SELECT * FROM users WHERE name = '%s'" % user_input
    # ruleid: sql-string-formatting
    cursor.executemany(query, [])
    query = "DELETE FROM users WHERE name = '{}'".format(user_input)
    # ruleid: sql-string-formatting
    cursor.executescript(query)
    query = "SELECT * FROM users ORDER BY "
    query += user_input
    # ruleid: sql-string-formatting
    cursor.execute(query)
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


def bad_leaves_function(run, user_input, cmd):
    """SQL formatted here and executed somewhere else."""
    # ruleid: sql-formatted-text-leaves-function
    run(f"SELECT * FROM users WHERE name = '{user_input}'")
    # ruleid: sql-formatted-text-leaves-function
    run(text(f"DELETE FROM users WHERE name = '{user_input}'"))
    # ruleid: sql-formatted-text-leaves-function
    run(query="INSERT INTO users VALUES ('%s')" % user_input)
    query = "UPDATE users SET name = '{}'".format(user_input)
    # ruleid: sql-formatted-text-leaves-function
    run(query)
    query = "SELECT * FROM users ORDER BY "
    query += user_input
    # ruleid: sql-formatted-text-leaves-function
    run(query)
    # ruleid: sql-formatted-text-leaves-function
    run(f"""\
        SELECT * FROM users WHERE name = '{user_input}'
    """.strip())
    # two rules on one line
    # ruleid: os-command, sql-formatted-text-leaves-function
    run(os.system(cmd), f"SELECT * FROM users WHERE name = '{user_input}'")


def bad_helper(user_input):
    # ruleid: sql-formatted-text-leaves-function
    return f"SELECT * FROM users WHERE name = '{user_input}'"


def bad_constant_prefix(user_input):
    # ruleid: sql-formatted-text-leaves-function
    return PREFIX + user_input


def bad_constant_template(user_input):
    # ruleid: sql-formatted-text-leaves-function
    return TEMPLATE.format(user_input)


def bad_generator(user_input):
    query = "SELECT * FROM users WHERE name = '" + user_input + "'"
    # ruleid: sql-formatted-text-leaves-function
    yield query


class BadRepository:
    def prepare(self, user_input):
        # ruleid: sql-formatted-text-leaves-function
        self.query = f"SELECT * FROM {user_input}"


def good_not_sql(show, log, user_input):
    """Ordinary text and logging must stay clean."""
    show(f"Select {user_input} from the menu", title=f"Delete {user_input} from the list?")
    show(f"SELECT an option: {user_input}", "Update " + user_input + " settings")
    log.info(f"SELECT * FROM users WHERE name = '{user_input}'")
    log.warning("slow query: %s", f"SELECT * FROM users WHERE name = '{user_input}'")
    print(f"DELETE FROM users WHERE name = '{user_input}'")
    raise ValueError(f"INSERT INTO users failed for {user_input}")


def good_parameterized(run, cursor, user_input):
    run("SELECT * FROM users WHERE name = ?", (user_input,))
    run("SELECT * FROM users WHERE name = %s", [f"{user_input}"])
    rows = cursor.execute("SELECT * FROM users WHERE name = ?", (user_input,))
    run(f"SELECT * FROM users")
    run("SELECT * FROM " + TABLE)
    return "SELECT * FROM users " + "WHERE name = ?", (user_input,)


def good(cursor, user_input, cmd, stream):
    cursor.execute("SELECT * FROM users WHERE name = ?", (user_input,))
    cursor.execute("SELECT * FROM users " + "WHERE name = ?", (user_input,))
    query = "SELECT * FROM users " + "WHERE " + "name = ?"
    cursor.execute(query, (user_input,))
    query = "SELECT * FROM users " \
        "WHERE name = ?"
    cursor.execute(query, (user_input,))
    query = "SELECT * FROM users WHERE 1=1"
    if user_input:
        query += " AND name = ?"
    cursor.execute(query, (user_input,))
    # formatting the parameter is safe, only the query text matters
    cursor.execute("SELECT * FROM users WHERE name LIKE ?", (f"%{user_input}%",))
    cursor.execute("SELECT * FROM users WHERE name LIKE ?", ("%" + user_input + "%",))
    cursor.executemany("INSERT INTO users VALUES (?)", [(f"{user_input}",)])
    cursor.execute(f"SELECT 1")
    cursor.execute("SELECT * FROM " + TABLE)
    subprocess.run(["echo", cmd])
    yaml.safe_load(stream)
    yaml.load(stream, Loader=yaml.SafeLoader)
    return hashlib.new("sha256", user_input.encode()).hexdigest()
