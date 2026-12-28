"""Synthetic records only. No GitHub requests or permanent proofs."""
from datetime import datetime, timezone
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import review as r

NOW = datetime(2027, 1, 2, 10, tzinfo=timezone.utc)


class Review(unittest.TestCase):
    def setUp(self):
        shared = dict(head_sha=r.TIP, head_branch="lite", run_attempt=2, status="completed", conclusion="success")
        self.run = dict(shared, id=42, created_at="2027-01-02T06:35:00Z", event="schedule", workflow_id=r.FLOW,
                        path=".github/workflows/lite-nightly.yml", repository=dict(id=r.RID), head_repository=dict(id=r.RID),
                        head_commit=dict(id=r.TIP, tree_id=r.TREE), run_number=21)
        self.jobs = [dict(shared, name=k, run_id=42, steps=[]) for k in ("plan", "verify", "build")]
        self.jobs[1]["steps"] = [dict(name="Gate the candidate on Lite behavior", conclusion="success")]
        self.steps = self.jobs[2]["steps"] = [dict(name=name, conclusion="success") for name in (
            "Compile without release credentials", "Check release privacy before artifact upload",
            "Encrypt candidate for the local signer", "Retain encrypted candidate")]
        self.item = dict(name="lite-candidate-2", id=19, size_in_bytes=400, digest="sha256:"+"2"*64,
                         expired=False, expires_at="2027-01-05T10:00:00Z",
                         workflow_run=dict(id=42, head_sha=r.TIP, head_branch="lite",
                                           repository_id=r.RID, head_repository_id=r.RID))
        self.page = dict(total_count=1, artifacts=[self.item])
        self.enterContext(patch.object(r, "get", side_effect=lambda path: {
            "runs": dict(total_count=1, workflow_runs=[self.run]),
            "jobs": dict(total_count=3, jobs=self.jobs), "artifacts": self.page
        }[path.split("?")[0].split("/")[-1]]))

    def test_attempt(self):
        self.assertEqual(r.inspect(NOW)[1]["artifact"], 19)
        for target, field, value in (
            (self.run, "event", "workflow_dispatch"), (self.run, "head_sha", "b"*40),
            (self.jobs[1], "run_attempt", 1), (self.steps[1], "conclusion", "skipped"),
            (self.item, "expired", True), (self.item, "name", "lite-candidate-1"),
            (self.item["workflow_run"], "id", 43), (self.page, "total_count", 2)):
            with self.subTest(field=field), patch.dict(target, {field: value}):
                self.assertRaises(ValueError, r.inspect, NOW)
        self.assertRaises(ValueError, r.inspect, NOW.replace(hour=16))

    def test_no_artifact(self):
        self.page.update(total_count=0, artifacts=[])
        self.assertRaises(ValueError, r.inspect, NOW)
        self.steps[-1]["conclusion"] = self.steps[-2]["conclusion"] = "skipped"
        self.assertIsNone(r.inspect(NOW)[1])

    def test_changed_evidence(self):
        with patch.object(r, "check_source"), patch.object(r, "inspect", side_effect=[
                ("ok", dict(digest="first")), ("ok", dict(digest="second"))]), patch.object(Path, "write_text") as write:
            self.assertRaises(ValueError, r.review)
            write.assert_not_called()


if __name__ == "__main__":
    unittest.main()
