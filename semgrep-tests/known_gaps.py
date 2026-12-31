"""Documented gaps of the SQL rules: cases that SHOULD be flagged and are not.

Same idea as the `expectedFailure` tests: CI checks this file with
`scripts/check_semgrep_rules.py --gaps`, and fails as soon as any `# gap:` case
starts being reported. Then update README.md (Limitations) and move the case to
semgrep-tests/test_rules.py. The `# ruleid:` controls must be flagged, which proves
the file was really analysed.

In every gap the query is built in one function and executed in another.
This file is intentionally vulnerable teaching material; never deploy it.
"""

def execute_it(cursor, query):
    cursor.execute(query)


def control_leaves_function(name):
    # ruleid: sql-formatted-text-leaves-function
    return f"SELECT * FROM users WHERE name = '{name}'"


def control_same_function(cursor, name):
    query = f"SELECT * FROM users WHERE name = '{name}'"
    # ruleid: sql-string-formatting
    cursor.execute(query)


def lowercase_sql(name):
    # gap: lowercase SQL (only UPPERCASE statements are recognised)
    return f"select * from users where name = '{name}'"


def common_table_expression(name):
    # gap: statement starting with WITH (or anything outside the recognised list)
    return f"WITH u AS (SELECT * FROM users) SELECT * FROM u WHERE name = '{name}'"


def where_fragment(name):
    # gap: a fragment of a query, not a whole statement
    return "WHERE name = '" + name + "'"


def columns_between_select_and_from(columns):
    # gap: the first literal has neither FROM nor *
    return "SELECT " + columns + " FROM users"


def implicit_concatenation(name):
    # gap: the statement and the placeholder are in different adjacent literals
    return ("SELECT * FROM users "
            f"WHERE name = '{name}'")


def handed_to_an_executor(pool, name):
    # gap: a method named execute*() where the query is not the first argument
    pool.execute(execute_it, f"SELECT * FROM users WHERE name = '{name}'")


def caller(cursor, name):
    execute_it(cursor, lowercase_sql(name))
