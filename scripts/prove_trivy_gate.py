#!/usr/bin/env python3
"""Prove that the Trivy Dockerfile gate can fail.

    python3 scripts/prove_trivy_gate.py [path/to/trivy]

Copies the repo's Dockerfile into temporary folders, breaks it in known ways, and
requires Trivy to report the expected check ID at HIGH/CRITICAL with exit code 1.
An unmodified copy is run first as a control: it must pass, so a Trivy that fails
for unrelated reasons cannot count as a catch.

A case counts as caught only when ALL of these hold:
* Trivy exited with code 1 (its code for "findings at the requested severity"),
* the JSON report is readable,
* the Dockerfile target is listed,
* the expected ID is reported with Status FAIL and Severity HIGH or CRITICAL.

Any other exit code (crash, download failure, bad flag), an empty or unreadable
report, a missing target, or a different ID is a miss. Stdlib only.
Exit code 0 = gate works, 1 = it does not.
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SEVERITY = "HIGH,CRITICAL"
TARGET = "Dockerfile"
BLOCKING = {"HIGH", "CRITICAL"}

USER_LINE = "USER app\n"

# name -> (expected check ID, function that breaks the Dockerfile text)


def user_root(text: str) -> str:
    if USER_LINE not in text:
        raise ValueError("Dockerfile has no 'USER app' line to break")
    return text.replace(USER_LINE, "USER root\n", 1)


def no_user(text: str) -> str:
    if USER_LINE not in text:
        raise ValueError("Dockerfile has no 'USER app' line to remove")
    return text.replace(USER_LINE, "", 1)


MUTATIONS = {
    "user-root": ("DS-0002", user_root),
    "no-user": ("DS-0002", no_user),
}


def judge(returncode: int, report_text: str, expected_id: str) -> tuple[bool, str]:
    """Return (caught, reason). Only exit 1 plus the expected FAIL counts as a catch."""
    if returncode != 1:
        return False, f"trivy exited {returncode} (expected 1 for findings), not a catch"
    try:
        report = json.loads(report_text)
    except (json.JSONDecodeError, TypeError) as error:
        return False, f"report is not valid JSON: {error}"
    if not isinstance(report, dict):
        return False, "report is not a JSON object"
    results = report.get("Results") or []
    targets = [r for r in results if r.get("Target") == TARGET]
    if not targets:
        return False, f"target {TARGET!r} is not listed in the report"
    reported = []
    for result in targets:
        for m in result.get("Misconfigurations") or []:
            if m.get("Status") != "FAIL":
                continue
            reported.append(f"{m.get('ID')}({m.get('Severity')})")
            if m.get("ID") == expected_id and m.get("Severity") in BLOCKING:
                return True, f"{expected_id} FAIL at {m.get('Severity')}"
    return False, f"expected {expected_id} not reported as FAIL; reported: {reported or 'none'}"


def run_trivy(trivy: str, folder: Path, report: Path) -> tuple[int, str, str]:
    try:
        run = subprocess.run(
            [trivy, "config", "--format", "json", "--output", str(report),
             "--severity", SEVERITY, "--exit-code", "1", "."],
            cwd=folder, capture_output=True, text=True, timeout=300,
        )
    except FileNotFoundError:
        return 127, "", f"trivy not found: {trivy}"
    text = report.read_text(encoding="utf-8") if report.exists() else ""
    return run.returncode, text, run.stderr


def main(argv: list[str]) -> int:
    trivy = argv[1] if len(argv) > 1 else "trivy"
    original = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    failed = 0
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)

        control = base / "control"
        control.mkdir()
        (control / "Dockerfile").write_text(original, encoding="utf-8")
        rc, text, err = run_trivy(trivy, control, base / "control.json")
        if rc != 0 or not text:
            print(f"CONTROL FAILED: clean Dockerfile gave exit {rc}: {err.strip()}")
            failed += 1
        else:
            try:
                report = json.loads(text)
                blocking = [
                    m for r in report.get("Results") or [] for m in r.get("Misconfigurations") or []
                    if m.get("Status") == "FAIL" and m.get("Severity") in BLOCKING
                ]
            except (json.JSONDecodeError, AttributeError):
                blocking = ["unreadable"]
            if blocking:
                print(f"CONTROL FAILED: clean Dockerfile has {len(blocking)} blocking finding(s)")
                failed += 1
            else:
                print("control: clean Dockerfile passes (exit 0, no blocking finding)")

        for name, (expected_id, mutate) in MUTATIONS.items():
            folder = base / name
            folder.mkdir()
            try:
                broken = mutate(original)
            except ValueError as error:
                print(f"MISSED {name}: {error}")
                failed += 1
                continue
            if broken == original:
                print(f"MISSED {name}: the edit did not change the file")
                failed += 1
                continue
            (folder / "Dockerfile").write_text(broken, encoding="utf-8")
            rc, text, err = run_trivy(trivy, folder, base / f"{name}.json")
            caught, reason = judge(rc, text, expected_id)
            if caught:
                print(f"CAUGHT {name}: {reason}")
            else:
                print(f"MISSED {name}: {reason}")
                if err.strip():
                    print(err.strip())
                failed += 1

    print(f"{len(MUTATIONS)} bad Dockerfiles, {failed} problem(s)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
