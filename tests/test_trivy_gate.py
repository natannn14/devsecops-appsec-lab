"""Tests for the Trivy config gate: the report checker and the proof that it can fail.

These run over canned Trivy output. The real Trivy run happens in CI (proof step).
"""

import importlib.util
import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


checker = load("check_trivy_report", "scripts/check_trivy_report.py")
proof = load("prove_trivy_gate", "scripts/prove_trivy_gate.py")


def report(target="Dockerfile", successes=20, failures=0, misconfigs=()):
    return {
        "Results": [{
            "Target": target,
            "Class": "config",
            "Type": "dockerfile",
            "MisconfSummary": {"Successes": successes, "Failures": failures},
            "Misconfigurations": list(misconfigs),
        }]
    }


def fail(id_, severity="HIGH", status="FAIL"):
    return {"ID": id_, "Severity": severity, "Status": status}


class TestReportChecker(unittest.TestCase):
    def test_clean_dockerfile_report_passes(self):
        problems, summary = checker.check_report(report())
        self.assertEqual(problems, [])
        self.assertEqual(summary, ["Dockerfile: 20 passed, 0 failed"])

    def test_empty_results_fail_as_zero_files_scanned(self):
        problems, _ = checker.check_report({"Results": []})
        self.assertTrue(any("nothing was scanned" in p for p in problems))

    def test_report_without_results_key_fails(self):
        problems, _ = checker.check_report({"SchemaVersion": 2})
        self.assertTrue(problems)

    def test_missing_dockerfile_target_fails(self):
        problems, _ = checker.check_report(report(target="docker-compose.yml"))
        self.assertTrue(any("'Dockerfile' is not listed" in p for p in problems))

    def test_zero_checks_ran_for_dockerfile_fails(self):
        problems, _ = checker.check_report(report(successes=0, failures=0))
        self.assertTrue(any("no misconfiguration checks ran" in p for p in problems))

    def test_blocking_failure_fails_even_if_exit_code_was_ignored(self):
        problems, _ = checker.check_report(report(failures=1, misconfigs=[fail("DS-0002")]))
        self.assertTrue(any("DS-0002 HIGH FAIL" in p for p in problems))

    def test_low_severity_failure_is_reported_but_not_blocking(self):
        problems, summary = checker.check_report(
            report(failures=1, misconfigs=[fail("DS-0026", severity="LOW")]))
        self.assertEqual(problems, [])
        self.assertEqual(summary, ["Dockerfile: 20 passed, 1 failed"])

    def test_non_object_report_fails(self):
        problems, _ = checker.check_report(["not", "a", "report"])
        self.assertTrue(problems)


class TestJudge(unittest.TestCase):
    def report_with(self, *misconfigs, target="Dockerfile"):
        return json.dumps(report(target=target, failures=len(misconfigs), misconfigs=misconfigs))

    def test_expected_id_at_high_is_caught(self):
        caught, _ = proof.judge(1, self.report_with(fail("DS-0002")), "DS-0002")
        self.assertTrue(caught)

    def test_expected_id_at_critical_is_caught(self):
        caught, _ = proof.judge(1, self.report_with(fail("DS-0002", "CRITICAL")), "DS-0002")
        self.assertTrue(caught)

    def test_exit_zero_is_not_a_catch_even_with_the_right_id(self):
        caught, reason = proof.judge(0, self.report_with(fail("DS-0002")), "DS-0002")
        self.assertFalse(caught)
        self.assertIn("exited 0", reason)

    def test_crash_exit_code_is_not_a_catch(self):
        caught, reason = proof.judge(2, self.report_with(fail("DS-0002")), "DS-0002")
        self.assertFalse(caught)
        self.assertIn("exited 2", reason)

    def test_download_failure_exit_code_is_not_a_catch(self):
        caught, _ = proof.judge(127, "", "DS-0002")
        self.assertFalse(caught)

    def test_empty_output_is_not_a_catch(self):
        caught, reason = proof.judge(1, "", "DS-0002")
        self.assertFalse(caught)
        self.assertIn("not valid JSON", reason)

    def test_truncated_output_is_not_a_catch(self):
        caught, _ = proof.judge(1, '{"Results": [', "DS-0002")
        self.assertFalse(caught)

    def test_wrong_id_is_not_a_catch(self):
        caught, reason = proof.judge(1, self.report_with(fail("DS-0005")), "DS-0002")
        self.assertFalse(caught)
        self.assertIn("DS-0005(HIGH)", reason)

    def test_no_dockerfile_target_is_not_a_catch(self):
        caught, reason = proof.judge(1, self.report_with(fail("DS-0002"), target="other"), "DS-0002")
        self.assertFalse(caught)
        self.assertIn("not listed", reason)

    def test_passing_check_with_the_right_id_is_not_a_catch(self):
        caught, _ = proof.judge(1, self.report_with(fail("DS-0002", status="PASS")), "DS-0002")
        self.assertFalse(caught)

    def test_right_id_at_low_severity_is_not_a_catch(self):
        caught, _ = proof.judge(1, self.report_with(fail("DS-0002", severity="LOW")), "DS-0002")
        self.assertFalse(caught)


class TestMutations(unittest.TestCase):
    DOCKERFILE = "FROM python:3.12-slim\nWORKDIR /app\nUSER app\nCMD [\"python3\"]\n"

    def test_user_root_replaces_the_user_line(self):
        broken = proof.user_root(self.DOCKERFILE)
        self.assertIn("USER root\n", broken)
        self.assertNotIn("USER app", broken)

    def test_no_user_removes_the_user_line(self):
        broken = proof.no_user(self.DOCKERFILE)
        self.assertNotIn("USER", broken)
        self.assertIn("WORKDIR /app", broken)

    def test_mutation_without_a_user_line_raises_instead_of_passing_silently(self):
        with self.assertRaises(ValueError):
            proof.user_root("FROM python:3.12-slim\n")
        with self.assertRaises(ValueError):
            proof.no_user("FROM python:3.12-slim\n")

    def test_every_mutation_expects_a_check_id(self):
        for name, (expected_id, _) in proof.MUTATIONS.items():
            self.assertRegex(expected_id, r"^DS-\d{4}$", name)

    def test_real_dockerfile_has_the_line_the_mutations_break(self):
        original = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn(proof.USER_LINE, original)


class TestRepoIsStillClean(unittest.TestCase):
    def test_real_dockerfile_mutations_change_the_file(self):
        original = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        for name, (_, mutate) in proof.MUTATIONS.items():
            self.assertNotEqual(mutate(original), original, name)


if __name__ == "__main__":
    unittest.main()
