"""Tests for the secure app and the SAST-lite scanner."""

import importlib.util
import pathlib
import sqlite3
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


app = load("app", "app/app.py")
scanner = load("security_scan", "scripts/security_scan.py")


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


if __name__ == "__main__":
    unittest.main()
