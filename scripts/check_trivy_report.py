#!/usr/bin/env python3
"""Fail when a Trivy config report does not prove that the Dockerfile was really scanned.

    python3 scripts/check_trivy_report.py report.json [--require-target Dockerfile]

Trivy exits 0 when it scanned nothing, so the exit code alone is a false green. This
script reads the JSON report and requires that:

* the report lists at least one result (zero files scanned is a failure),
* the required target (default: Dockerfile) is listed,
* that target ran misconfiguration checks (Successes + Failures > 0),
* no failing check at HIGH or CRITICAL is present.

Stdlib only. Exit code 0 = the scan covered the target and found nothing blocking,
1 = it did not, or the report is unreadable.
"""

import argparse
import json
import sys
from pathlib import Path

BLOCKING = {"HIGH", "CRITICAL"}


def check_report(report, required_target: str = "Dockerfile") -> tuple[list[str], list[str]]:
    """Return (problems, summary lines) for a parsed Trivy JSON report."""
    problems: list[str] = []
    summary: list[str] = []
    if not isinstance(report, dict):
        return ["report is not a JSON object"], summary

    results = report.get("Results") or []
    if not results:
        problems.append("report lists no results: nothing was scanned")

    for result in results:
        target = result.get("Target", "?")
        summ = result.get("MisconfSummary") or {}
        successes = summ.get("Successes", 0)
        failures = summ.get("Failures", 0)
        summary.append(f"{target}: {successes} passed, {failures} failed")
        for m in result.get("Misconfigurations") or []:
            if m.get("Status") == "FAIL" and m.get("Severity") in BLOCKING:
                problems.append(f"{target}: {m.get('ID')} {m.get('Severity')} FAIL")

    matches = [r for r in results if r.get("Target") == required_target]
    if not matches:
        problems.append(f"target {required_target!r} is not listed in the report")
    else:
        for r in matches:
            summ = r.get("MisconfSummary") or {}
            if summ.get("Successes", 0) + summ.get("Failures", 0) <= 0:
                problems.append(f"no misconfiguration checks ran for {required_target!r}")

    return problems, summary


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("report", type=Path)
    parser.add_argument("--require-target", default="Dockerfile")
    args = parser.parse_args(argv[1:])
    try:
        report = json.loads(args.report.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        print(f"cannot read Trivy report {args.report}: {error}")
        return 1
    problems, summary = check_report(report, args.require_target)
    for line in summary:
        print(line)
    for problem in problems:
        print(f"FAIL {problem}")
    if problems:
        return 1
    print(f"OK: {args.require_target} was scanned and nothing blocking was found")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
