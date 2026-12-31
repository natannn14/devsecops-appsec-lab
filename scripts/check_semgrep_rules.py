#!/usr/bin/env python3
"""Check Semgrep's JSON output against the `# ruleid:` annotations in a test file.

    semgrep --config .semgrep.yml --json semgrep-tests/ | \
        python3 scripts/check_semgrep_rules.py semgrep-tests/test_rules.py

Every annotated line must be flagged by exactly the annotated rules (`# ruleid: a, b`
when two rules fire on one line), and no other line may be flagged (so the `good`
examples stay clean). Used in CI because `semgrep --test`
crashes there.

    semgrep --config .semgrep.yml --json examples/ > report.json
    python3 scripts/check_semgrep_rules.py \
        --require sql-string-formatting:examples/vulnerable_app.py:19 < report.json

`--require` demands one specific finding (rule, file and line), so CI fails if the
rules stop catching the example.

    semgrep --config .semgrep.yml --json semgrep-tests/known_gaps.py > report.json
    python3 scripts/check_semgrep_rules.py --gaps semgrep-tests/known_gaps.py < report.json

`--gaps` checks documented blind spots: the `# ruleid:` controls must be flagged and
nothing else may be, so CI fails when a `# gap:` case starts being caught. It also
fails if the file was not scanned or Semgrep reported errors. Stdlib only. Exit code 0 = match, 1 = mismatch.
"""

import json
import re
import sys
from pathlib import Path


def expected_from_annotations(source: str) -> dict[int, set[str]]:
    expected = {}
    for number, line in enumerate(source.splitlines(), start=1):
        match = re.search(r"# ruleid: ([\w-]+(?:, *[\w-]+)*)", line)
        if match:
            # the annotation sits above the bad line
            expected[number + 1] = {rule.strip() for rule in match.group(1).split(",")}
    return expected


def found_from_semgrep(report: dict, filename: str) -> dict[int, set[str]]:
    found: dict[int, set[str]] = {}
    for result in report.get("results", []):
        if Path(result["path"]).name == Path(filename).name:
            rule = result["check_id"].split(".")[-1]
            found.setdefault(result["start"]["line"], set()).add(rule)
    return found


def names(rules: set[str]) -> str:
    return ", ".join(sorted(rules)) or "nothing"


def count_gap_annotations(source: str) -> int:
    return len(re.findall(r"(?m)^[ \t]*# gap:", source))


def compare(expected: dict[int, set[str]], found: dict[int, set[str]]) -> list[str]:
    problems = [
        f"line {line}: expected {names(rules)}, got {names(found.get(line, set()))}"
        for line, rules in sorted(expected.items())
        if found.get(line, set()) != rules
    ]
    problems += [
        f"line {line}: unexpected finding {names(rules)}"
        for line, rules in sorted(found.items())
        if line not in expected
    ]
    return problems


def check_gaps(report: dict, filename: str, source: str) -> list[str]:
    """Problems with a known-gaps file; an empty list means every gap is still open."""
    problems = [f"semgrep error: {e.get('message', e)}" for e in report.get("errors", [])]
    scanned = report.get("paths", {}).get("scanned", [])
    if Path(filename).as_posix() not in [Path(p).as_posix() for p in scanned]:
        problems.append(f"{filename} was not scanned")
    controls = expected_from_annotations(source)
    if not controls:
        problems.append("no `# ruleid:` control in the gaps file")
    if count_gap_annotations(source) == 0:
        problems.append("no `# gap:` case in the gaps file")
    found = found_from_semgrep(report, filename)
    for line, rules in sorted(controls.items()):
        if found.get(line, set()) != rules:
            got = names(found.get(line, set()))
            problems.append(f"line {line}: control expected {names(rules)}, got {got}")
    problems += [
        f"line {line}: {names(rules)} now catches a documented gap; update README.md "
        "(Limitations) and move the case to semgrep-tests/test_rules.py"
        for line, rules in sorted(found.items())
        if line not in controls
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
    if len(argv) == 3 and argv[1] == "--gaps":
        source = Path(argv[2]).read_text(encoding="utf-8")
        problems = check_gaps(json.load(sys.stdin), argv[2], source)
        for problem in problems:
            print(f"MISMATCH {problem}")
        print(f"{count_gap_annotations(source)} documented gap(s), {len(problems)} problem(s)")
        return 1 if problems else 0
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
