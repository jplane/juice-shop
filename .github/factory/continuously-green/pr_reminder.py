#!/usr/bin/env python3
"""Post a bounded pre-merge reminder on a trusted factory PR."""

import os
import sys
from pathlib import Path

import pr_scope_guard as guard

REMINDER = (
    "<!-- factory-guard-reminder-v1 -->\n"
    "Before merging, rerun the factory guard and confirm it passes for the "
    "current PR head. Review the result and merge manually."
)


def remind(api, event, policy):
    repository = guard.object_field(event, "repository")
    event_pr = guard.object_field(event, "pull_request")
    number = event_pr.get("number")
    branch = repository.get("default_branch")
    event_head = guard.object_field(event_pr, "head").get("sha")
    event_base = guard.object_field(event_pr, "base").get("sha")
    if (
        not isinstance(number, int)
        or isinstance(number, bool)
        or number < 1
        or not isinstance(repository.get("full_name"), str)
        or repository["full_name"].lower() != api.repository.lower()
        or not isinstance(branch, str)
        or not branch
        or not isinstance(event_head, str)
        or not guard.SHA.fullmatch(event_head)
        or not isinstance(event_base, str)
        or not guard.SHA.fullmatch(event_base)
    ):
        raise guard.Blocked("PR event identity is malformed")

    path = f"{api.prefix}/pulls/{number}"
    pr = api.get(path)
    head = guard.object_field(pr, "head")
    base = guard.object_field(pr, "base")
    base_repo = guard.object_field(base, "repo")
    if (
        pr.get("state") != "open"
        or head.get("sha") != event_head
        or base.get("sha") != event_base
        or base.get("ref") != branch
        or not isinstance(base_repo.get("full_name"), str)
        or base_repo["full_name"].lower() != api.repository.lower()
    ):
        raise guard.Blocked("PR or base/head changed since the event")
    if not guard.is_factory_pr(pr, policy):
        return "Ordinary PR; no reminder posted."

    comments_path = f"{api.prefix}/issues/{number}/comments"
    comments = api.list_complete(comments_path, 100)
    if any(
        not isinstance(comment, dict) or not isinstance(comment.get("body"), str)
        for comment in comments
    ):
        raise guard.Blocked("PR comments are malformed")
    if any(comment["body"] == REMINDER for comment in comments):
        return "Reminder already present."
    current = api.get(path)
    if current != pr:
        raise guard.Blocked("PR changed before reminder publication")

    try:
        created, links = api.request(
            comments_path, method="POST", payload={"body": REMINDER}
        )
    except guard.Blocked as exc:
        raise guard.Blocked(
            "Comment write failed or is ambiguous; reconcile before retrying"
        ) from exc
    if (
        links
        or not isinstance(created, dict)
        or not isinstance(created.get("id"), int)
        or isinstance(created.get("id"), bool)
        or created["id"] < 1
        or created.get("body") != REMINDER
    ):
        raise guard.Blocked("Comment result is ambiguous; reconcile before retrying")
    return "Reminder posted."


def main():
    try:
        if os.environ.get("GITHUB_EVENT_NAME") != "pull_request_target":
            raise guard.Blocked("A pull_request_target event is required")
        event_path = os.environ.get("GITHUB_EVENT_PATH")
        if not event_path:
            raise guard.Blocked("GitHub event payload is unavailable")
        api = guard.GitHub(
            os.environ.get("GITHUB_REPOSITORY"), os.environ.get("GH_TOKEN")
        )
        result = remind(
            api,
            guard.load_json(Path(event_path)),
            guard.validate_policy(guard.load_json(guard.POLICY)),
        )
    except (guard.Blocked, ValueError, KeyError, TypeError) as exc:
        print(f"Reminder blocked: {exc}", file=sys.stderr)
        return 1
    print(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
