"""Unit tests for the worker's workflow. They need Git but no cluster."""

import base64
import json
import sys
import tarfile
import tempfile
import unittest
from io import BytesIO
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "worker"))
import open_code_review  # noqa: E402
import worker  # noqa: E402

VERDICT = '```json\n{"verdicts": [{"finding": 1, "verdict": "rejected", "reason": "It is intended."}]}\n```'
FINDING = json.dumps({"findings": [{"file": "a.txt", "line": 1, "message": "Wrong", "severity": "blocking"}]})


def shell(script):
    return ["bash", "-c", script]


class PerformTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.workspace = worker.Workspace(self.directory.name)
        buffer = BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            entry = tarfile.TarInfo("a.txt")
            entry.size = 4
            archive.addfile(entry, BytesIO(b"old\n"))
        self.workspace.prepare(buffer.getvalue())

    def perform(self, command, resume="true", **options):
        harness = {"model": "m", "report": "text", "env": {}, "api_key": {}, "command": shell(command),
                   "resume": shell(resume)}
        return worker.perform(self.workspace, {
            "harness": harness, "auth": "api_key", "prompt": "p", "checks": [], "reviewers": [], "review_rounds": 1,
            "final_review": True, "review_model": "", "wall_seconds": 30, **options}, None)

    def patch(self, result, name="patch_base64"):
        return base64.b64decode(result[name]).decode()

    def test_keeps_the_change_when_time_runs_out(self):
        result = self.perform("echo new > a.txt; sleep 30", wall_seconds=1)
        self.assertEqual((result["stop_reason"], result["stopped_during"]), ("timeout", "coding"))
        self.assertIn("+new", self.patch(result, "first_patch_base64"))

    def test_keeps_both_versions_and_a_rejected_finding(self):
        result = self.perform("echo first > a.txt", f"echo second > a.txt; cat <<'X'\n{VERDICT}\nX",
                              reviewers=[{"name": "r", "command": f"echo '{FINDING}'"}], final_review=False)
        self.assertIn("+first", self.patch(result, "first_patch_base64"))
        self.assertIn("+second", self.patch(result))
        self.assertEqual(result["review"], "revised")
        self.assertEqual([item["verdict"] for item in result["verdicts"][0]], ["rejected"])
        self.assertEqual([item["phase"] for item in result["phases"]],
                         ["coding", "checks", "review", "revision", "checks"])

    def test_a_reviewer_that_fails_is_not_an_approval(self):
        for command in ("exit 1", "echo not json", "echo '{}'"):
            result = self.perform("echo new > a.txt", reviewers=[{"name": "r", "command": command}])
            self.assertEqual(result["review"], "error", command)

    def test_failed_check_is_sent_back(self):
        result = self.perform("echo first > a.txt", "echo second > a.txt", checks=["grep second a.txt"])
        self.assertEqual(result["revisions"], 1)
        self.assertTrue(result["checks"][0]["passed"])


class OpenCodeReviewTest(unittest.TestCase):
    def report(self, **changes):
        comment = {"path": "a.py", "start_line": 3, "content": "Wrong", "severity": "high"}
        return {"status": "complete", "comments": [comment, dict(comment)],
                "manifest": {"terminal_state": "complete", "coverage": {"failed": [], "excluded": []}}, **changes}

    def test_drops_repeated_comments(self):
        self.assertEqual([item["severity"] for item in open_code_review.findings(self.report())], ["blocking"])

    def test_refuses_a_partial_review(self):
        failed = {"terminal_state": "complete", "coverage": {"failed": [{"path": "b.py"}]}}
        for changes in ({"manifest": failed}, {"status": "partial"}, {"manifest": None},
                        {"summary": {"budget_exceeded": True}}):
            with self.assertRaises(ValueError):
                open_code_review.findings(self.report(**changes))


if __name__ == "__main__":
    unittest.main()
