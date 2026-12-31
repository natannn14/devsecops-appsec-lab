#!/usr/bin/env python3
"""Check Semgrep's JSON output against the `# ruleid:` annotations in a test file.

    semgrep --config .semgrep.yml --json semgrep-tests/ | \
        python3 scripts/check_semgrep_rules.py semgrep-tests/test_rules.py

Every annotated line must be flagged by exactly that rule, and no other line may be
flagged (so the `good` examples stay clean). Used in CI because `semgrep --test`
crashes there.

    semgrep --config .semgrep.yml --json examples/ > report.json
    python3 scripts/check_semgrep_rules.py \
        --require sql-string-formatting:examples/vulnerable_app.py:19 < report.json

`--require` demands one specific finding (rule, file and line), so CI fails if the
rules stop catching the example. Stdlib only. Exit code 0 = match, 1 = mismatch.
"""

import json
import re
import sys
from pathlib import Path


def expected_from_annotations(source: str) -> dict[int, str]:
    expected = {}
    for number, line in enumerate(source.splitlines(), start=1):
        match = re.search(r"# ruleid: (\S+)", line)
        if match:
            expected[number + 1] = match.group(1)  # the annotation sits above the bad line
    return expected


def found_from_semgrep(report: dict, filename: str) -> dict[int, str]:
    found = {}
    for result in report.get("results", []):
        if Path(result["path"]).name == Path(filename).name:
            found[result["start"]["line"]] = result["check_id"].split(".")[-1]
    return found


def compare(expected: dict[int, str], found: dict[int, str]) -> list[str]:
    problems = [
        f"line {line}: expected {rule}, got {found.get(line, 'nothing')}"
        for line, rule in sorted(expected.items())
        if found.get(line) != rule
    ]
    problems += [
        f"line {line}: unexpected finding {rule}"
        for line, rule in sorted(found.items())
        if line not in expected
    ]
    return problems


def has_finding(report: dict, requirement: str) -> bool:
    """True if the report has the finding described as `rule:path:line`."""
    rule, path, line = requirement.split(":")
    return any(
        result["check_id"].split(".")[-1] == rule
        and Path(result["path"]).as_posix() == path
        and result["start"]["line"] == int(line)
        for result in report.get("results", [])
    )


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[1] == "--require":
        found_it = has_finding(json.load(sys.stdin), argv[2])
        print(f"{'found' if found_it else 'MISMATCH missing'} {argv[2]}")
        return 0 if found_it else 1
    if len(argv) != 2:
        print(__doc__)
        return 2
    expected = expected_from_annotations(Path(argv[1]).read_text(encoding="utf-8"))
    found = found_from_semgrep(json.load(sys.stdin), argv[1])
    problems = compare(expected, found)
    for problem in problems:
        print(f"MISMATCH {problem}")
    if not expected:
        print("MISMATCH no `# ruleid:` annotations found in the test file")
        return 1
    print(f"{len(expected)} annotated lines checked, {len(problems)} mismatch(es)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
