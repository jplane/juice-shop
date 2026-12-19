#!/usr/bin/env python3
"""Select at most one unqueued alert and dispatch its reviewed triage workflow.

Automatic dispatch is disabled until the policy, model data flow, and adapted
triage sources are separately reviewed and approved. A dispatch is not an
atomic issue creation; never retry an ambiguous write without reconciliation.
"""

from __future__ import annotations

import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import pr_scope_guard as guard
import security_intake

WORKFLOWS = {
    "code-scanning-alert": "security-triage-code-scanning",
    "dependabot-alert": "security-triage-dependabot",
}
MAX_MANAGED_ISSUES = 20
MAX_ALERTS_PER_KIND = 100


def existing_ids(issues, schema):
    seen = set()
    for issue in issues:
        if (
            not isinstance(issue, dict)
            or "pull_request" in issue
            or issue.get("state") not in {"open", "closed"}
            or not isinstance(issue.get("labels"), list)
            or not any(
                isinstance(label, dict) and label.get("name") == "factory:managed"
                for label in issue["labels"]
            )
        ):
            raise guard.Blocked("Managed issue enumeration is malformed")
        item = guard.extract_work_item(issue.get("body"), schema)
        correlation = item["correlationId"]
        if correlation in seen:
            raise guard.Blocked(
                "Duplicate managed correlations require human reconciliation"
            )
        seen.add(correlation)
    return seen


def choose_alert(api, kinds, seen, contract, now):
    ordered = sorted(kinds)
    if len(ordered) > 1 and now.toordinal() % 2:
        ordered.reverse()
    for kind in ordered:
        area = guard.KINDS[kind][1]
        alerts = api.list_complete(
            f"{api.prefix}/{area}?state=open", MAX_ALERTS_PER_KIND
        )
        numbers = []
        for alert in alerts:
            if (
                not isinstance(alert, dict)
                or alert.get("state") != "open"
                or not isinstance(alert.get("number"), int)
                or isinstance(alert.get("number"), bool)
                or alert["number"] < 1
            ):
                raise guard.Blocked("Alert enumeration is malformed or stale")
            numbers.append(alert["number"])
        if len(set(numbers)) != len(numbers):
            raise guard.Blocked("Alert enumeration contains duplicate numbers")
        for number in sorted(numbers):
            correlation = security_intake.correlation_id(
                contract, "github.com", api.repository, kind, str(number)
            )
            if correlation not in seen:
                return kind, number
    return None


def verify_reviewed_source(kind, root):
    name = WORKFLOWS[kind]
    source = root / ".github" / "workflows" / f"{name}.md"
    lock = root / ".github" / "workflows" / f"{name}.lock.yml"
    try:
        text = source.read_text(encoding="utf-8")
        lock_text = lock.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise guard.Blocked(
            "Reviewed active triage source and lock are unavailable"
        ) from exc
    if (
        not re.search(r"(?m)^<!-- factory-automatic-triage-v1 -->$", text)
        or "This workflow only runs after a human manually dispatches it" in text
        or "workflow_dispatch:" not in lock_text
    ):
        raise guard.Blocked(
            "Active triage source is not adapted for automatic dispatch"
        )


def run(api, event, policy, contract, schema, root, now):
    guard.validate_policy(policy)
    if not policy["automaticIntakeEnabled"]:
        return "Automatic intake is disabled by policy."
    if (
        not policy["fullAlertResponseModelProcessingApproved"]
        or not policy["automaticTriageSourcesReviewed"]
        or not policy["enabledAlertKinds"]
    ):
        raise guard.Blocked(
            "Automatic intake approvals or alert kinds are not configured"
        )
    if not isinstance(event, dict) or not isinstance(event.get("repository"), dict):
        raise guard.Blocked("GitHub event payload is malformed")
    repo = event["repository"]
    branch = repo.get("default_branch")
    if (
        not isinstance(repo.get("full_name"), str)
        or repo["full_name"].lower() != api.repository.lower()
        or not isinstance(branch, str)
        or not branch
        or os.environ.get("GITHUB_REF") != f"refs/heads/{branch}"
        or os.environ.get("GITHUB_EVENT_NAME") not in {"schedule", "workflow_dispatch"}
    ):
        raise guard.Blocked("Automatic intake must run on the target default branch")
    issues = api.list_complete(
        f"{api.prefix}/issues?state=all&labels=factory%3Amanaged", MAX_MANAGED_ISSUES
    )
    seen = existing_ids(issues, schema)
    selection = choose_alert(api, policy["enabledAlertKinds"], seen, contract, now)
    if selection is None:
        return "No unqueued alert was selected."
    kind, number = selection
    verify_reviewed_source(kind, root)
    workflow = WORKFLOWS[kind] + ".lock.yml"
    api.request(
        f"{api.prefix}/actions/workflows/{workflow}/dispatches",
        method="POST",
        payload={"ref": branch, "inputs": {"alert_number": str(number)}},
    )
    return "One triage workflow was dispatched; reconcile the result before retrying."


def main():
    try:
        policy = guard.validate_policy(guard.load_json(guard.POLICY))
        if not policy["automaticIntakeEnabled"]:
            print("Automatic intake is disabled by policy.")
            return 0
        api = guard.GitHub(
            os.environ.get("GITHUB_REPOSITORY"), os.environ.get("GH_TOKEN")
        )
        event_path = os.environ.get("GITHUB_EVENT_PATH")
        if not event_path:
            raise guard.Blocked("GitHub event payload is unavailable")
        result = run(
            api,
            guard.load_json(Path(event_path)),
            policy,
            guard.load_json(guard.CONTRACT),
            guard.load_json(guard.WORK_ITEM_SCHEMA),
            Path(os.environ.get("GITHUB_WORKSPACE", "")),
            datetime.now(timezone.utc),
        )
    except (guard.Blocked, ValueError, KeyError, TypeError) as exc:
        print(f"Automatic intake blocked: {exc}", file=sys.stderr)
        return 1
    print(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
