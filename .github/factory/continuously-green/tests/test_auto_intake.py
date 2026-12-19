import copy
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import auto_intake
import pr_scope_guard as guard
from test_pr_scope_guard import CONTRACT, POLICY, REPO, SCHEMA, fixture

NOW = datetime(2026, 12, 19, tzinfo=timezone.utc)
ENABLED = dict(
    POLICY,
    automaticIntakeEnabled=True,
    fullAlertResponseModelProcessingApproved=True,
    automaticTriageSourcesReviewed=True,
    enabledAlertKinds=["code-scanning-alert"],
)


class FakeAPI:
    repository = REPO
    prefix = f"/repos/{REPO}"

    def __init__(self):
        self.issues = []
        self.alerts = [{"number": 7, "state": "open"}]
        self.dispatches = []

    def list_complete(self, path, maximum):
        if "/issues?" in path:
            data = self.issues
        elif "/code-scanning/alerts?" in path or "/dependabot/alerts?" in path:
            data = self.alerts
        else:
            raise AssertionError(path)
        if len(data) > maximum:
            raise guard.Blocked("GitHub enumeration exceeds its bound")
        return copy.deepcopy(data)

    def request(self, path, *, method, payload):
        self.dispatches.append((path, method, payload))
        return None, ""


class AutoIntakeTests(unittest.TestCase):
    def setUp(self):
        self.api = FakeAPI()
        self.event = {"repository": {"full_name": REPO, "default_branch": "master"}}
        self.environment = {
            "GITHUB_REF": "refs/heads/master",
            "GITHUB_EVENT_NAME": "schedule",
        }

    def run_intake(self, policy=ENABLED):
        with patch.dict(os.environ, self.environment):
            return auto_intake.run(
                self.api, self.event, policy, CONTRACT, SCHEMA, Path("/unused"), NOW
            )

    def test_default_policy_does_not_read_or_dispatch(self):
        self.api.list_complete = lambda *_: self.fail("unexpected API read")
        self.assertIn("disabled", self.run_intake(POLICY))
        self.assertEqual(self.api.dispatches, [])

    def test_missing_data_or_source_review_approval_blocks(self):
        for key in (
            "fullAlertResponseModelProcessingApproved",
            "automaticTriageSourcesReviewed",
        ):
            with (
                self.subTest(key=key),
                self.assertRaisesRegex(guard.Blocked, "approvals"),
            ):
                self.run_intake(dict(ENABLED, **{key: False}))

    @patch.object(auto_intake, "verify_reviewed_source")
    def test_dispatches_only_one_unqueued_alert(self, verify):
        self.api.alerts = [
            {"number": 10, "state": "open"},
            {"number": 7, "state": "open"},
        ]
        self.assertIn("One triage", self.run_intake())
        self.assertEqual(len(self.api.dispatches), 1)
        path, method, payload = self.api.dispatches[0]
        self.assertTrue(
            path.endswith("/security-triage-code-scanning.lock.yml/dispatches")
        )
        self.assertEqual(method, "POST")
        self.assertEqual(payload, {"ref": "master", "inputs": {"alert_number": "7"}})
        verify.assert_called_once()

    def test_closed_managed_issue_prevents_requeue(self):
        _, issue, _, _, _ = fixture()
        issue["state"] = "closed"
        self.api.issues = [issue]
        self.assertIn("No unqueued", self.run_intake())
        self.assertEqual(self.api.dispatches, [])

    @patch.object(auto_intake, "verify_reviewed_source")
    def test_dependabot_selection_dispatches_its_workflow(self, _verify):
        policy = dict(ENABLED, enabledAlertKinds=["dependabot-alert"])
        self.assertIn("One triage", self.run_intake(policy))
        self.assertIn(
            "/security-triage-dependabot.lock.yml/dispatches",
            self.api.dispatches[0][0],
        )

    def test_incomplete_or_duplicate_work_and_alerts_stop(self):
        _, issue, _, _, _ = fixture()
        cases = [
            ([issue] * 21, self.api.alerts),
            ([issue, issue], self.api.alerts),
            ([dict(issue, body="broken")], self.api.alerts),
            ([], [{"number": 7, "state": "open"}] * 101),
            ([], [{"number": 7, "state": "fixed"}]),
        ]
        for issues, alerts in cases:
            with self.subTest(issues=len(issues), alerts=len(alerts)):
                self.api.issues, self.api.alerts = issues, alerts
                with self.assertRaises(guard.Blocked):
                    self.run_intake()
                self.assertEqual(self.api.dispatches, [])

    def test_unreviewed_manual_source_is_never_dispatched(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            workflow = root / ".github" / "workflows"
            workflow.mkdir(parents=True)
            name = auto_intake.WORKFLOWS["code-scanning-alert"]
            (workflow / f"{name}.md").write_text(
                "This workflow only runs after a human manually dispatches it"
            )
            (workflow / f"{name}.lock.yml").write_text("workflow_dispatch:\n")
            with self.assertRaisesRegex(guard.Blocked, "not adapted"):
                auto_intake.verify_reviewed_source("code-scanning-alert", root)

    def test_enumeration_with_a_next_page_fails_closed(self):
        api = guard.GitHub(REPO, "test-token")
        with (
            patch.object(
                api,
                "request",
                return_value=([], '<https://api.github.com/x>; rel="next"'),
            ),
            self.assertRaisesRegex(guard.Blocked, "incomplete"),
        ):
            api.list_complete(f"{api.prefix}/issues", 20)

    @patch.object(auto_intake, "verify_reviewed_source")
    def test_ambiguous_dispatch_is_not_retried(self, _verify):
        def fail(*args, **kwargs):
            self.api.dispatches.append((args, kwargs))
            raise guard.Blocked("GitHub API request failed")

        self.api.request = fail
        with self.assertRaisesRegex(guard.Blocked, "request failed"):
            self.run_intake()
        self.assertEqual(len(self.api.dispatches), 1)


if __name__ == "__main__":
    unittest.main()
