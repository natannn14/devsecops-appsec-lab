#!/usr/bin/env python3
"""SAST-lite scanner for this lab (stdlib only).

Usage:
    python3 scripts/security_scan.py app/          # expect: no findings
    python3 scripts/security_scan.py examples/     # expect: findings
    python3 scripts/security_scan.py app/ --json

Checks: hardcoded secrets, SQL string formatting (f-string, +, {}, %), shell=True,
os.system/os.popen, eval/exec, pickle/yaml.load, and weak password hashing
(md5/sha1, including `from hashlib import md5`).

It matches one line at a time, so it cannot see SQL built across lines, secrets in
dict literals or `shell=True` passed through a variable. Those gaps are listed as
expected failures in tests/test_security_lab.py. Semgrep in CI covers only part of
them; see Limitations in README.md.
Exit code: 0 = clean, 1 = findings, 2 = input error.
This complements, not replaces, Semgrep/Gitleaks/Trivy in CI.
"""

import argparse
import json
import re
import sys
from pathlib import Path

PATTERNS = [
    (
        "hardcoded_secret",
        "high",
        re.compile(r"(?i)(api[_-]?key|secret|password|token)\s*=\s*['\"][^'\"]{8,}['\"]"),
        "Move secrets to environment/Key Vault, rotate if ever real.",
    ),
    (
        "sql_string_formatting",
        "high",
        re.compile(r"(?i)(execute|query)\s*\(\s*f['\"]|SELECT.+['\"]\s*\+|SELECT.+\{"),
        "Use parameterized queries, never format user input into SQL.",
    ),
    (
        "shell_true",
        "high",
        re.compile(r"shell\s*=\s*True"),
        "Avoid shell=True with user input; pass an argument list.",
    ),
    (
        "eval_exec",
        "high",
        re.compile(r"\b(eval|exec)\s*\("),
        "Never eval/exec untrusted input.",
    ),
    (
        "weak_password_hash",
        "medium",
        re.compile(
            r"hashlib\.(md5|sha1)\s*\("
            r"|hashlib\.new\(\s*['\"](md5|sha1)['\"]"
            r"|from\s+hashlib\s+import\s+[^\n]*\b(md5|sha1)\b"
        ),
        "Use PBKDF2/bcrypt/Argon2 for passwords, not fast hashes.",
    ),
    (
        "sql_percent_formatting",
        "high",
        re.compile(r"(?i)\b(SELECT|INSERT|UPDATE|DELETE)\b.+['\"]\s*%\s*[\w(\[]"),
        "Use parameterized queries, never format user input into SQL.",
    ),
    (
        "os_command",
        "high",
        re.compile(r"\bos\.(system|popen)\s*\("),
        "Runs a shell; use subprocess with an argument list instead.",
    ),
    (
        "unsafe_deserialization",
        "high",
        re.compile(r"\bpickle\.loads?\s*\(|\byaml\.load\s*\((?!.*Safe)"),
        "Never deserialize untrusted data with pickle or yaml.load; use json or yaml.safe_load.",
    ),
]


def scan_text(text: str, path: str = "<text>") -> list[dict]:
    findings = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for rule, severity, pattern, reason in PATTERNS:
            if pattern.search(line):
                findings.append(
                    {
                        "file": path,
                        "line": lineno,
                        "rule": rule,
                        "severity": severity,
                        "reason": reason,
                    }
                )
    return findings


def scan_path(path: Path) -> list[dict]:
    files = [path] if path.is_file() else sorted(path.rglob("*.py"))
    findings: list[dict] = []
    for file in files:
        findings += scan_text(
            file.read_text(encoding="utf-8", errors="ignore"), str(file)
        )
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="SAST-lite security scanner")
    parser.add_argument("path", help="File or directory to scan")
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    args = parser.parse_args()

    path = Path(args.path)
    if not path.exists():
        print(f"Path not found: {path}", file=sys.stderr)
        return 2

    findings = scan_path(path)
    if args.json:
        print(json.dumps({"findings": findings, "count": len(findings)}, indent=2))
    else:
        print(f"=== Security Scan | {len(findings)} finding(s) in {path} ===")
        for finding in findings:
            print(f"[{finding['severity'].upper()}] {finding['file']}:"
                  f"{finding['line']} {finding['rule']}")
            print(f"    {finding['reason']}")
        if not findings:
            print("Clean against the lab baseline.")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
