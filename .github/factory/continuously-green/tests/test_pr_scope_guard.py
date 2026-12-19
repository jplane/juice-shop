import copy
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pr_reminder
import pr_scope_guard as guard
import security_intake

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = guard.load_json(guard.CONTRACT)
SCHEMA = guard.load_json(guard.WORK_ITEM_SCHEMA)
HEAD = "a" * 40
BASE = "b" * 40
REPO = "jplane/juice-shop"
POLICY = {
    "schemaVersion": "1.0",
    "approvers": ["reviewer"],
    "factoryBotLogins": ["factory-app[bot]"],
    "automaticIntakeEnabled": False,
    "fullAlertResponseModelProcessingApproved": False,
    "automaticTriageSourcesReviewed": False,
    "enabledAlertKinds": [],
}


def fixture(kind="code-scanning-alert"):
    area = guard.KINDS[kind][0]
    item = security_intake.build_intake(
        contract=CONTRACT,
        host="github.com",
        repository=REPO,
        source_kind=kind,
        alert_number="7",
        status="open",
        severity="low",
        source_url=f"https://github.com/{REPO}/security/{area}/7",
        observed_at="2026-12-19T00:00:00Z",
        affected_paths=["src/a.ts"],
    )["workItem"]
    body = "```factory-work-item.v1\n" + json.dumps(item) + "\n```"
    labels = [
        {"name": name}
        for name in (
            "factory:managed",
            "factory:scenario:continuously-green",
            "factory:stage:queue",
            "factory:state:proposed",
            f"factory:kind:{kind}",
        )
    ]
    issue = {"state": "open", "body": body, "labels": labels}
    pr = {
        "state": "open",
        "user": {"login": "factory-app[bot]", "type": "Bot"},
        "head": {"sha": HEAD, "ref": "factory/continuously-green/example"},
        "base": {"sha": BASE, "ref": "master", "repo": {"full_name": REPO}},
        "changed_files": 1,
        "body": f"https://github.com/{REPO}/issues/5\n{item['correlationId']}",
    }
    event = {
        "repository": {"full_name": REPO, "default_branch": "master"},
        "pull_request": {"number": 9, "head": {"sha": HEAD}, "base": {"sha": BASE}},
    }
    comment = {
        "user": {"login": "reviewer", "type": "User"},
        "body": guard.approval_command(item, HEAD),
        "created_at": "2026-12-19T00:00:00Z",
        "updated_at": "2026-12-19T00:00:00Z",
    }
    return item, issue, pr, event, comment


class FakeAPI:
    repository = REPO
    prefix = f"/repos/{REPO}"

    def __init__(self, kind="code-scanning-alert"):
        self.item, self.issue, self.pr, self.event, self.comment = fixture(kind)
        self.api_area = guard.KINDS[kind][1]
        self.files = [{"filename": "src/a.ts", "status": "modified"}]
        self.alert = {"state": "open"}
        self.comments = [self.comment]

    def get(self, path):
        if path == f"{self.prefix}/pulls/9":
            return copy.deepcopy(self.pr)
        if path == f"{self.prefix}/issues/5":
            return copy.deepcopy(self.issue)
        if path == f"{self.prefix}/{self.api_area}/7":
            return copy.deepcopy(self.alert)
        raise AssertionError(path)

    def list_complete(self, path, maximum):
        if path == f"{self.prefix}/issues/5/comments":
            return copy.deepcopy(self.comments)
        if path == f"{self.prefix}/pulls/9/files":
            return copy.deepcopy(self.files)
        raise AssertionError(path)


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.api = FakeAPI()

    def check(self, policy=POLICY):
        return guard.check_pr(self.api, self.api.event, policy, CONTRACT, SCHEMA)

    def test_approved_work_item_passes(self):
        self.assertIn("Guard passed", self.check())

    def test_dependabot_work_item_uses_its_own_alert_endpoint(self):
        self.api = FakeAPI("dependabot-alert")
        self.assertIn("Guard passed", self.check())

    def test_default_policy_denies(self):
        policy = dict(POLICY, approvers=[])
        with self.assertRaisesRegex(guard.Blocked, "No human approvers"):
            self.check(policy)

    def test_scope_and_head_changes_invalidate_approval(self):
        self.api.item["scope"]["includePaths"] = ["src/other.ts"]
        self.api.issue["body"] = (
            "```factory-work-item.v1\n" + json.dumps(self.api.item) + "\n```"
        )
        with self.assertRaisesRegex(guard.Blocked, "Human approval missing"):
            self.check()
        self.api = FakeAPI()
        self.api.pr["head"]["sha"] = "c" * 40
        with self.assertRaisesRegex(guard.Blocked, "changed"):
            self.check()

    def test_wrong_actor_bot_or_edited_approval_is_rejected(self):
        for change in (
            {"user": {"login": "other", "type": "User"}},
            {"user": {"login": "reviewer", "type": "Bot"}},
            {"updated_at": "2026-12-19T00:01:00Z"},
        ):
            with self.subTest(change=change):
                self.api = FakeAPI()
                self.api.comments[0].update(change)
                with self.assertRaisesRegex(guard.Blocked, "Human approval missing"):
                    self.check()

    def test_out_of_scope_and_renamed_previous_paths_are_rejected(self):
        for changed in (
            {"filename": "src/other.ts", "status": "modified"},
            {
                "filename": "src/a.ts",
                "previous_filename": "src/other.ts",
                "status": "renamed",
            },
        ):
            with self.subTest(changed=changed):
                self.api.files = [changed]
                with self.assertRaisesRegex(guard.Blocked, "outside"):
                    self.check()

    def test_repository_root_is_not_a_valid_path(self):
        self.assertFalse(guard.valid_path("."))

    def test_missing_event_repository_or_pr_metadata_is_blocked(self):
        self.api.event["repository"] = {}
        with self.assertRaisesRegex(guard.Blocked, "repository identity"):
            self.check()
        self.api = FakeAPI()
        self.api.pr["base"]["repo"] = None
        with self.assertRaisesRegex(guard.Blocked, "metadata is malformed"):
            self.check()

    def test_changed_issue_during_check_is_rejected(self):
        original_get = self.api.get
        issue_reads = 0

        def changed_get(path):
            nonlocal issue_reads
            result = original_get(path)
            if path.endswith("/issues/5"):
                issue_reads += 1
                if issue_reads == 2:
                    result["body"] += "\nchanged"
            return result

        self.api.get = changed_get
        with self.assertRaisesRegex(guard.Blocked, "changed during"):
            self.check()

    def test_incomplete_files_closed_alert_and_malformed_item_fail(self):
        self.api.pr["changed_files"] = 2
        with self.assertRaisesRegex(guard.Blocked, "incomplete"):
            self.check()
        self.api = FakeAPI()
        self.api.alert["state"] = "fixed"
        with self.assertRaisesRegex(guard.Blocked, "not open"):
            self.check()
        self.api = FakeAPI()
        self.api.issue["body"] = "```factory-work-item.v1\n{}\n```"
        with self.assertRaisesRegex(guard.Blocked, "shared schema"):
            self.check()

    def test_manual_rerun_checks_current_alert_state(self):
        self.assertIn("rerun immediately before human merge", self.check())
        self.api.alert["state"] = "fixed"
        with self.assertRaisesRegex(guard.Blocked, "not open"):
            self.check()

    def test_duplicate_json_keys_and_multiple_work_item_blocks_fail(self):
        with self.assertRaisesRegex(guard.Blocked, "duplicate keys"):
            guard.parse_json('{"state":"open","state":"closed"}')
        body = self.api.issue["body"]
        with self.assertRaisesRegex(guard.Blocked, "exactly one"):
            guard.extract_work_item(body + "\n" + body, SCHEMA)

    def test_mismatched_correlation_and_labels_fail(self):
        self.api.item["correlationId"] = (
            "fc.continuously-green.code-scanning-alert." + "0" * 12
        )
        self.api.issue["body"] = (
            "```factory-work-item.v1\n" + json.dumps(self.api.item) + "\n```"
        )
        with self.assertRaisesRegex(guard.Blocked, "correlation"):
            self.check()
        self.api = FakeAPI()
        self.api.issue["labels"].append({"name": "factory:state:approved"})
        with self.assertRaisesRegex(guard.Blocked, "labels"):
            self.check()

    def test_ordinary_human_pr_passes_but_ambiguous_prs_block(self):
        self.api.pr.update(user={"login": "human", "type": "User"}, body="ordinary")
        self.api.pr["head"]["ref"] = "feature/example"
        self.assertIn("Ordinary PR", self.check())
        self.api.pr["head"]["ref"] = "factory/continuously-green/example"
        with self.assertRaisesRegex(guard.Blocked, "provenance"):
            self.check()
        self.api.pr["head"]["ref"] = "feature/example"
        self.api.pr["user"] = {"login": "unknown[bot]", "type": "Bot"}
        with self.assertRaisesRegex(guard.Blocked, "provenance"):
            self.check()

    def test_unconfigured_factory_identity_blocks_factory_pr(self):
        with self.assertRaisesRegex(guard.Blocked, "provenance"):
            self.check(dict(POLICY, factoryBotLogins=[]))

    def test_api_rejects_paths_outside_repository(self):
        api = guard.GitHub(REPO, "test-token")
        with self.assertRaisesRegex(guard.Blocked, "outside"):
            api.request("/graphql", method="POST")


class ReminderAPI(FakeAPI):
    def __init__(self):
        super().__init__()
        self.pr_comments = []
        self.posts = []

    def list_complete(self, path, maximum):
        if path == f"{self.prefix}/issues/9/comments":
            return copy.deepcopy(self.pr_comments)
        return super().list_complete(path, maximum)

    def request(self, path, *, method, payload):
        self.posts.append((path, method, payload))
        return {"id": 123, "body": payload["body"]}, ""


class ReminderTests(unittest.TestCase):
    def setUp(self):
        self.api = ReminderAPI()

    def remind(self, policy=POLICY):
        return pr_reminder.remind(self.api, self.api.event, policy)

    def test_posts_reminder_and_skips_existing_exact_reminder(self):
        self.assertIn("posted", self.remind())
        self.assertEqual(
            self.api.posts,
            [
                (
                    f"{self.api.prefix}/issues/9/comments",
                    "POST",
                    {"body": pr_reminder.REMINDER},
                )
            ],
        )
        self.api.pr_comments = [{"body": pr_reminder.REMINDER}]
        self.assertIn("already present", self.remind())
        self.assertEqual(len(self.api.posts), 1)

    def test_ordinary_pr_skips_and_unknown_bot_blocks(self):
        self.api.pr.update(user={"login": "human", "type": "User"}, body="ordinary")
        self.api.pr["head"]["ref"] = "feature/example"
        self.assertIn("Ordinary PR", self.remind())
        self.api.pr["user"] = {"login": "other[bot]", "type": "Bot"}
        with self.assertRaisesRegex(guard.Blocked, "provenance"):
            self.remind()
        self.assertEqual(self.api.posts, [])

    def test_stale_pr_and_malformed_comments_block_publication(self):
        self.api.pr["head"]["sha"] = "c" * 40
        with self.assertRaisesRegex(guard.Blocked, "changed"):
            self.remind()
        self.api = ReminderAPI()
        self.api.pr_comments = [{"body": None}]
        with self.assertRaisesRegex(guard.Blocked, "malformed"):
            self.remind()
        self.assertEqual(self.api.posts, [])

    def test_incomplete_listing_or_ambiguous_write_fails_without_retry(self):
        def incomplete(*_args):
            raise guard.Blocked("GitHub enumeration is incomplete")

        self.api.list_complete = incomplete
        with self.assertRaisesRegex(guard.Blocked, "incomplete"):
            self.remind()
        self.assertEqual(self.api.posts, [])
        self.api = ReminderAPI()

        def fail_write(*args, **kwargs):
            self.api.posts.append((args, kwargs))
            raise guard.Blocked("GitHub API request failed")

        self.api.request = fail_write
        with self.assertRaisesRegex(guard.Blocked, "reconcile before retrying"):
            self.remind()
        self.assertEqual(len(self.api.posts), 1)


if __name__ == "__main__":
    unittest.main()
