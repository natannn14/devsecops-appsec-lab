#!/usr/bin/env python3
"""Prove that the Gitleaks gate can fail.

    python3 scripts/prove_secret_gate.py [path/to/gitleaks]

Plants fake secrets in a temporary folder and requires Gitleaks, with this repo's
.gitleaks.toml, to report every one of them. Two are planted under the names of the
files that hold allowlisted fake values, to prove the allowlist covers those values
and not the whole file. The secrets are random and generated at run time, so nothing
that looks like a credential is committed.

The report is checked instead of the exit code, because Gitleaks also exits 1 on a
configuration error. Stdlib only. Exit code 0 = gate works, 1 = it does not.
"""

import json
import random
import string
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def fake(prefix: str, alphabet: str, length: int) -> str:
    # sample, not choices: no repeated characters keeps the entropy above the rules' minimum
    return prefix + "".join(random.SystemRandom().sample(alphabet, length))


def planted_secrets() -> dict[str, tuple[str, str]]:
    """Return {file: (rule expected to fire, fake secret)}."""
    alphanumeric = string.ascii_letters + string.digits
    return {
        "app/settings.py": ("github-pat", fake("ghp_", alphanumeric, 36)),
        "app/cloud.py": ("aws-access-token", fake("AKIA", string.ascii_uppercase + "234567", 16)),
        "examples/vulnerable_app.py": ("github-pat", fake("ghp_", alphanumeric, 36)),
        "tests/test_security_lab.py": ("github-pat", fake("ghp_", alphanumeric, 36)),
    }


def main(argv: list[str]) -> int:
    gitleaks = argv[1] if len(argv) > 1 else "gitleaks"
    planted = planted_secrets()
    with tempfile.TemporaryDirectory() as tmp:
        target, report = Path(tmp) / "repo", Path(tmp) / "report.json"
        for name, (_, secret) in planted.items():
            file = target / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(f'value = "{secret}"\n', encoding="utf-8")
        try:
            run = subprocess.run(
                [gitleaks, "dir", ".", "--config", str(ROOT / ".gitleaks.toml"),
                 "--no-banner", "--report-format", "json", "--report-path", str(report)],
                cwd=target, capture_output=True, text=True, timeout=60,
            )
        except FileNotFoundError:
            print(f"gitleaks not found: {gitleaks}")
            return 1
        if not report.exists():
            print(f"gitleaks wrote no report (exit {run.returncode}):\n{run.stderr}")
            return 1
        findings = json.loads(report.read_text(encoding="utf-8")) or []

    found = {(finding["File"], finding["RuleID"]) for finding in findings}
    missed = [(name, rule) for name, (rule, _) in planted.items() if (name, rule) not in found]
    for name, rule in missed:
        print(f"MISSED {rule} planted in {name}")
    print(f"{len(planted)} fake secrets planted, {len(missed)} missed")
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
