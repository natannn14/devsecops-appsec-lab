"""Tests for the secure app and the SAST-lite scanner."""

import contextlib
import io
import importlib.util
import json
import pathlib
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


app = load("app", "app/app.py")
scanner = load("security_scan", "scripts/security_scan.py")
checker = load("check_semgrep_rules", "scripts/check_semgrep_rules.py")


class TestSecureApp(unittest.TestCase):
    def test_password_hash_roundtrip(self):
        stored = app.hash_password("correct horse battery staple")
        self.assertTrue(app.verify_password("correct horse battery staple", stored))
        self.assertFalse(app.verify_password("wrong", stored))

    def test_sql_injection_does_not_return_rows(self):
        conn = sqlite3.connect(":memory:")
        conn.execute(
            "CREATE TABLE users (id INTEGER, username TEXT, password_hash TEXT)"
        )
        conn.execute("INSERT INTO users VALUES (1, 'alice', 'x')")
        self.assertIsNotNone(app.get_user_by_name(conn, "alice"))
        self.assertIsNone(app.get_user_by_name(conn, "' OR '1'='1"))

    def test_verify_password_rejects_absurd_iterations(self):
        stored = "pbkdf2_sha256$999999999$00$00"
        self.assertFalse(app.verify_password("x", stored))

    def test_username_rejects_trailing_newline(self):
        self.assertTrue(app.validate_username("alice"))
        self.assertFalse(app.validate_username("admin\n"))
        self.assertFalse(app.validate_username("admin "))

    def test_security_headers(self):
        headers = app.security_headers()
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        self.assertIn("default-src 'self'", headers["Content-Security-Policy"])


class TestParameterizedQuery(unittest.TestCase):
    """Test the query layer WITHOUT the input validation in front of it.

    get_user_by_name rejects `' OR '1'='1` before any SQL runs, so a test through
    it would pass even if the query were built with an f-string. These tests call
    find_user directly, and include a vulnerable control to show the payload is
    really dangerous in this schema.
    """

    PAYLOAD = "' OR '1'='1"

    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.execute(
            "CREATE TABLE users (id INTEGER, username TEXT, password_hash TEXT)"
        )
        self.conn.execute("INSERT INTO users VALUES (1, 'alice', 'x')")

    def vulnerable_find(self, username):
        """The flaw this lab fixes, kept only as a control for the tests."""
        query = f"SELECT id, username, password_hash FROM users WHERE username = '{username}'"
        return self.conn.execute(query).fetchone()

    def test_control_the_payload_is_dangerous_with_string_formatting(self):
        self.assertIsNotNone(self.vulnerable_find(self.PAYLOAD))

    def test_find_user_treats_the_payload_as_data(self):
        self.assertIsNone(app.find_user(self.conn, self.PAYLOAD))

    def test_a_user_literally_named_like_the_payload_is_found_only_by_exact_match(self):
        self.conn.execute("INSERT INTO users VALUES (2, ?, 'y')", (self.PAYLOAD,))
        row = app.find_user(self.conn, self.PAYLOAD)
        self.assertEqual(row[0], 2)
        self.assertEqual(app.find_user(self.conn, "alice")[0], 1)

    def test_validation_is_a_separate_layer(self):
        self.assertIsNone(app.get_user_by_name(self.conn, self.PAYLOAD))
        self.assertFalse(app.validate_username(self.PAYLOAD))


class TestScanner(unittest.TestCase):
    def test_secure_app_is_clean(self):
        self.assertEqual(scanner.scan_path(ROOT / "app"), [])

    def test_vulnerable_example_is_flagged(self):
        findings = scanner.scan_path(ROOT / "examples")
        rules = {f["rule"] for f in findings}
        self.assertEqual(
            rules,
            {
                "hardcoded_secret",
                "sql_string_formatting",
                "weak_password_hash",
                "shell_true",
            },
        )


class TestScannerRules(unittest.TestCase):
    def rules(self, code):
        return {f["rule"] for f in scanner.scan_text(code)}

    def test_percent_formatted_sql(self):
        self.assertIn("sql_percent_formatting", self.rules('q = "SELECT * FROM u WHERE n = \'%s\'" % name'))

    def test_os_system_and_popen(self):
        self.assertIn("os_command", self.rules('os.system("ping " + host)'))
        self.assertIn("os_command", self.rules("os.popen(cmd)"))

    def test_pickle_and_unsafe_yaml(self):
        self.assertIn("unsafe_deserialization", self.rules("obj = pickle.loads(data)"))
        self.assertIn("unsafe_deserialization", self.rules("cfg = yaml.load(stream)"))

    def test_safe_yaml_is_not_flagged(self):
        self.assertEqual(self.rules("cfg = yaml.safe_load(stream)"), set())
        self.assertEqual(self.rules("cfg = yaml.load(stream, Loader=yaml.SafeLoader)"), set())

    def test_weak_hash_through_import_alias_or_hashlib_new(self):
        self.assertIn("weak_password_hash", self.rules("from hashlib import md5"))
        self.assertIn("weak_password_hash", self.rules('h = hashlib.new("md5", pw)'))
        self.assertNotIn("weak_password_hash", self.rules('h = hashlib.new("sha256", data)'))


class TestScannerKnownLimits(unittest.TestCase):
    """Things a line-by-line regex scanner cannot see.

    Each test states what SHOULD be flagged and is marked expectedFailure, so the
    gap is visible. If the scanner ever learns one of these, the test starts
    "unexpectedly succeeding" and fails the suite: remove the decorator then.
    """

    def rules(self, code):
        return {f["rule"] for f in scanner.scan_text(code)}

    @unittest.expectedFailure
    def test_sql_built_across_two_lines(self):
        code = "q = \"SELECT * FROM u WHERE n = '\" \\\n    + name + \"'\""
        self.assertTrue(self.rules(code))

    @unittest.expectedFailure
    def test_secret_inside_a_dict_literal(self):
        self.assertIn("hardcoded_secret", self.rules('cfg = {"api_key": "sk_live_abcdefghijklmnop"}'))

    @unittest.expectedFailure
    def test_shell_true_passed_through_a_variable(self):
        self.assertIn("shell_true", self.rules('kw = {"shell": True}\nsubprocess.run(cmd, **kw)'))


class TestSemgrepChecker(unittest.TestCase):
    def test_annotation_applies_to_the_next_line(self):
        source = "x = 1\n# ruleid: shell-true\nsubprocess.run(c, shell=True)\n"
        self.assertEqual(checker.expected_from_annotations(source), {3: {"shell-true"}})

    def test_missing_wrong_and_extra_findings_are_all_reported(self):
        problems = checker.compare(
            {3: {"shell-true"}, 5: {"os-command"}}, {3: {"os-command"}, 9: {"shell-true"}}
        )
        self.assertEqual(len(problems), 3)

    def test_exact_match_has_no_problems(self):
        self.assertEqual(checker.compare({3: {"a"}}, {3: {"a"}}), [])

    def test_one_annotation_can_name_two_rules(self):
        source = "# ruleid: os-command, shell-true\nx\n"
        self.assertEqual(checker.expected_from_annotations(source), {2: {"os-command", "shell-true"}})

    def test_two_findings_on_one_line_do_not_overwrite_each_other(self):
        results = [
            {"check_id": rule, "path": "t.py", "start": {"line": 2}} for rule in ("b", "a")
        ]
        found = checker.found_from_semgrep({"results": results}, "t.py")
        self.assertEqual(found, {2: {"a", "b"}})
        # whichever comes last, a second rule on an annotated line is a mismatch
        self.assertEqual(len(checker.compare({2: {"a"}}, found)), 1)
        self.assertEqual(len(checker.compare({2: {"b"}}, found)), 1)
        self.assertEqual(checker.compare({2: {"a", "b"}}, found), [])

    REPORT = {
        "results": [
            {"check_id": "sql-rule", "path": "examples/a.py", "start": {"line": 19}}
        ]
    }

    def test_required_finding_is_accepted(self):
        self.assertTrue(checker.has_finding(self.REPORT, "sql-rule:examples/a.py:19"))

    def test_required_finding_needs_the_same_rule_file_and_line(self):
        for wrong in ("other:examples/a.py:19", "sql-rule:app/a.py:19", "sql-rule:examples/a.py:18"):
            self.assertFalse(checker.has_finding(self.REPORT, wrong), wrong)
        self.assertFalse(checker.has_finding({"results": []}, "sql-rule:examples/a.py:19"))


class TestSemgrepKnownGaps(unittest.TestCase):
    """`--gaps` must fail when a gap closes, and never pass on an unanalysed file."""

    SOURCE = "# ruleid: sql-rule\ncontrol\n# gap: lowercase\nmissed\n"

    def report(self, lines=(2,), errors=(), scanned=("semgrep-tests/gaps.py",)):
        return {
            "results": [
                {"check_id": "sql-rule", "path": "semgrep-tests/gaps.py", "start": {"line": n}}
                for n in lines
            ],
            "errors": [{"message": m} for m in errors],
            "paths": {"scanned": list(scanned)},
        }

    def problems(self, report, source=SOURCE):
        return checker.check_gaps(report, "semgrep-tests/gaps.py", source)

    def run_gaps_main(self, filename, report):
        output = io.StringIO()
        with patch("sys.stdin", io.StringIO(json.dumps(report))):
            with contextlib.redirect_stdout(output):
                result = checker.main(["check_semgrep_rules.py", "--gaps", filename])
        return result, output.getvalue()

    def test_open_gap_with_a_caught_control_passes(self):
        self.assertEqual(self.problems(self.report()), [])

    def test_docstring_mention_is_not_counted_as_a_gap(self):
        source = '"""The text # gap: here is only documentation."""\n# ruleid: sql-rule\ncontrol\n# gap: actual\nmissed\n'
        report = self.report(lines=(3,))
        with tempfile.TemporaryDirectory() as temp_dir:
            path = pathlib.Path(temp_dir) / "gaps.py"
            path.write_text(source, encoding="utf-8")
            report["paths"]["scanned"] = [str(path)]
            result, output = self.run_gaps_main(str(path), report)
        self.assertEqual(result, 0)
        self.assertEqual(output, "1 documented gap(s), 0 problem(s)\n")

    def test_docstring_only_gap_mention_is_rejected(self):
        source = '"""The text # gap: here is only documentation."""\n# ruleid: sql-rule\ncontrol\n'
        problems = self.problems(self.report(lines=(3,)), source)
        self.assertIn("no `# gap:` case in the gaps file", problems)

    def test_real_known_gaps_file_has_six_documented_gaps(self):
        path = ROOT / "semgrep-tests/known_gaps.py"
        source = path.read_text(encoding="utf-8")
        controls = checker.expected_from_annotations(source)
        report = {
            "results": [
                {"check_id": rule, "path": str(path), "start": {"line": line}}
                for line, rules in controls.items()
                for rule in rules
            ],
            "paths": {"scanned": [str(path)]},
        }
        result, output = self.run_gaps_main(str(path), report)
        self.assertEqual(result, 0)
        self.assertEqual(output, "6 documented gap(s), 0 problem(s)\n")

    def test_a_closed_gap_fails_and_asks_for_the_docs(self):
        problems = self.problems(self.report(lines=(2, 4)))
        self.assertEqual(len(problems), 1)
        self.assertIn("README.md", problems[0])

    def test_empty_report_fails(self):
        self.assertTrue(self.problems({}))
        self.assertTrue(self.problems(self.report(lines=())))

    def test_parse_errors_and_unscanned_files_fail(self):
        self.assertTrue(self.problems(self.report(errors=["syntax error"])))
        self.assertTrue(self.problems(self.report(scanned=())))

    def test_a_file_without_control_or_gap_fails(self):
        self.assertTrue(self.problems(self.report(lines=()), "# gap: x\nmissed\n"))
        self.assertTrue(self.problems(self.report(), "# ruleid: sql-rule\ncontrol\n"))


if __name__ == "__main__":
    unittest.main()
