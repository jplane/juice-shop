#!/usr/bin/env python3
"""Verify factory PRs against human-approved work-item snapshots.

An approver listed in policy comments on the work-item issue with the exact
command printed by this check. Rerun the check after approval. The command
binds the complete work item and PR head; it does not replace PR review.
The alert can change after the check: rerun it immediately before human merge.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

try:
    import jsonschema
except ImportError:
    sys.exit("Guard blocked: Python jsonschema is unavailable.")

import security_intake

ROOT = Path(__file__).resolve().parents[1]
CONTRACTS = ROOT / "contracts"
WORK_ITEM_SCHEMA = CONTRACTS / "factory-work-item.schema.json"
CONTRACT = CONTRACTS / "factory-contract.json"
POLICY = Path(__file__).with_name("policy.json")
KINDS = {
    "code-scanning-alert": ("code-scanning", "code-scanning/alerts"),
    "dependabot-alert": ("dependabot", "dependabot/alerts"),
}
BLOCK = re.compile(r"(?ms)^```factory-work-item\.v1[ \t]*\r?\n(.*?)\r?\n```[ \t]*$")
REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
SHA = re.compile(r"[0-9a-f]{40}")
MAX_RESPONSE_BYTES = 5_000_000


class Blocked(Exception):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise Blocked("GitHub API redirects require manual review")


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise Blocked("JSON contains duplicate keys")
        obj[key] = value
    return obj


def parse_json(raw):
    try:
        return json.loads(raw, object_pairs_hook=unique_object)
    except (ValueError, UnicodeDecodeError) as exc:
        raise Blocked("JSON is invalid") from exc


def load_json(path):
    try:
        return parse_json(path.read_bytes())
    except OSError as exc:
        raise Blocked("Required configuration or contract is unavailable") from exc


def validate_policy(policy):
    expected = {
        "schemaVersion",
        "approvers",
        "factoryBotLogins",
        "automaticIntakeEnabled",
        "fullAlertResponseModelProcessingApproved",
        "automaticTriageSourcesReviewed",
        "enabledAlertKinds",
    }
    if not isinstance(policy, dict) or set(policy) != expected:
        raise Blocked("Policy is malformed")
    if policy["schemaVersion"] != "1.0":
        raise Blocked("Policy version is unsupported")
    for key in ("approvers", "factoryBotLogins"):
        users = policy[key]
        pattern = (
            r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?"
            if key == "approvers"
            else r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?\[bot\]"
        )
        if (
            not isinstance(users, list)
            or any(
                not isinstance(user, str) or not re.fullmatch(pattern, user)
                for user in users
            )
            or len({user.lower() for user in users}) != len(users)
        ):
            raise Blocked(f"Policy {key} are malformed")
    for key in (
        "automaticIntakeEnabled",
        "fullAlertResponseModelProcessingApproved",
        "automaticTriageSourcesReviewed",
    ):
        if not isinstance(policy[key], bool):
            raise Blocked("Policy flags must be booleans")
    kinds = policy["enabledAlertKinds"]
    if (
        not isinstance(kinds, list)
        or any(not isinstance(kind, str) or kind not in KINDS for kind in kinds)
        or len(set(kinds)) != len(kinds)
    ):
        raise Blocked("Policy alert kinds are malformed")
    return policy


class GitHub:
    def __init__(self, repository, token):
        if not isinstance(repository, str) or not REPOSITORY.fullmatch(repository):
            raise Blocked("Repository identity is malformed")
        if not token:
            raise Blocked("GitHub token is unavailable")
        self.repository = repository
        self.token = token
        self.prefix = f"/repos/{repository}"

    def request(self, path, *, method="GET", payload=None):
        if not path.startswith(self.prefix + "/"):
            raise Blocked("API path is outside the target repository")
        url = "https://api.github.com" + path
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.token}",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        data = None
        if payload is not None:
            data = json.dumps(payload, separators=(",", ":")).encode()
            headers["Content-Type"] = "application/json"
        request = Request(url, data=data, headers=headers, method=method)
        try:
            with build_opener(NoRedirect()).open(request, timeout=30) as response:
                body = response.read(MAX_RESPONSE_BYTES + 1)
                links = response.headers.get("Link", "")
        except HTTPError as exc:
            raise Blocked(f"GitHub API request failed with HTTP {exc.code}") from exc
        except (URLError, TimeoutError, OSError) as exc:
            raise Blocked("GitHub API request failed") from exc
        if len(body) > MAX_RESPONSE_BYTES:
            raise Blocked("GitHub API response exceeds the safety bound")
        if not body:
            return None, links
        return parse_json(body), links

    def get(self, path):
        value, links = self.request(path)
        if links:
            raise Blocked("Unexpected pagination for a single record")
        return value

    def list_complete(self, path, maximum):
        separator = "&" if "?" in path else "?"
        value, links = self.request(f"{path}{separator}per_page=100")
        if not isinstance(value, list) or len(value) > maximum or bool(links):
            raise Blocked("GitHub enumeration is incomplete or exceeds its bound")
        return value


def extract_work_item(body, schema):
    if not isinstance(body, str):
        raise Blocked("Work-item body is unavailable")
    blocks = BLOCK.findall(body)
    if len(blocks) != 1:
        raise Blocked("Work item must contain exactly one JSON block")
    item = parse_json(blocks[0])
    try:
        jsonschema.Draft202012Validator(
            schema, format_checker=jsonschema.FormatChecker()
        ).validate(item)
    except (jsonschema.ValidationError, jsonschema.SchemaError) as exc:
        raise Blocked("Work item does not match the shared schema") from exc
    return item


def valid_path(path):
    if not isinstance(path, str) or path in {"", "."}:
        return False
    try:
        return security_intake._paths([path], 1) == [path]
    except ValueError:
        return False


def alert_identity(item, repository, contract):
    kind = item.get("kind")
    if (
        item.get("scenario") != "continuously-green"
        or kind not in KINDS
        or item.get("source", {}).get("kind") != kind
    ):
        raise Blocked("Work-item scenario or source kind is unsupported")
    url = item["source"]["locator"]
    parsed = urlsplit(url)
    area, api_area = KINDS[kind]
    expected = re.compile(
        rf"/{re.escape(repository)}/security/{area}/([1-9][0-9]*)/?",
        re.IGNORECASE,
    )
    match = expected.fullmatch(parsed.path)
    if (
        parsed.scheme != "https"
        or parsed.netloc.lower() != "github.com"
        or parsed.query
        or parsed.fragment
        or not match
    ):
        raise Blocked("Work-item source URL is invalid")
    number = match.group(1)
    expected_id = security_intake.correlation_id(
        contract, "github.com", repository, kind, number
    )
    if item.get("correlationId") != expected_id:
        raise Blocked("Work-item correlation does not match the source alert")
    return api_area, number


def issue_number_from_pr(body, repository):
    if not isinstance(body, str):
        raise Blocked("PR body is unavailable")
    pattern = re.compile(
        rf"https://github\.com/{re.escape(repository)}/issues/([1-9][0-9]*)"
        r"(?![0-9A-Za-z_/-])",
        re.IGNORECASE,
    )
    numbers = set(pattern.findall(body))
    if len(numbers) != 1:
        raise Blocked("PR must link exactly one work-item issue")
    return numbers.pop()


def validate_issue(issue, item, repository):
    if (
        not isinstance(issue, dict)
        or issue.get("state") != "open"
        or "pull_request" in issue
    ):
        raise Blocked("Work-item issue is unavailable or not open")
    if item.get("state") not in {
        "proposed",
        "queued",
        "in-progress",
        "review-required",
        "approved",
    }:
        raise Blocked("Work item is not in an eligible state")
    scope = item.get("scope", {})
    if scope.get("repository", "").lower() != repository.lower():
        raise Blocked("Work-item scope targets another repository")
    include = scope.get("includePaths")
    exclude = scope.get("excludePaths")
    if (
        not isinstance(include, list)
        or not include
        or not isinstance(exclude, list)
        or not all(valid_path(path) for path in include + exclude)
        or set(include) & set(exclude)
    ):
        raise Blocked("Work-item path scope is invalid")
    labels = issue.get("labels")
    if not isinstance(labels, list) or any(
        not isinstance(label, dict) or not isinstance(label.get("name"), str)
        for label in labels
    ):
        raise Blocked("Work-item labels are unavailable")
    names = [label["name"] for label in labels]
    required = {
        "factory:managed",
        "factory:scenario:continuously-green",
        f"factory:kind:{item['kind']}",
        f"factory:stage:{item['stage']}",
        f"factory:state:{item['state']}",
    }
    if not required.issubset(names) or any(
        sum(name.startswith(prefix) for name in names) != 1
        for prefix in (
            "factory:scenario:",
            "factory:kind:",
            "factory:stage:",
            "factory:state:",
        )
    ):
        raise Blocked("Work-item labels contradict its payload")
    return set(include), set(exclude)


def approval_command(item, head):
    canonical = json.dumps(
        item, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return f"/factory-approve {digest} {head}"


def verify_approval(comments, policy, command):
    allowed = {name.lower() for name in policy["approvers"]}
    if not allowed:
        raise Blocked("No human approvers are configured")
    for comment in comments:
        if not isinstance(comment, dict):
            raise Blocked("Issue comments are malformed")
        user = comment.get("user")
        if (
            isinstance(user, dict)
            and user.get("type") == "User"
            and isinstance(user.get("login"), str)
            and user["login"].lower() in allowed
            and comment.get("body") == command
            and isinstance(comment.get("created_at"), str)
            and comment.get("created_at") == comment.get("updated_at")
        ):
            return
    raise Blocked(f"Human approval missing. Post this exact issue comment: {command}")


def verify_files(files, changed_count, include, exclude):
    if (
        not isinstance(changed_count, int)
        or isinstance(changed_count, bool)
        or not 1 <= changed_count <= 20
        or len(files) != changed_count
    ):
        raise Blocked(
            "Changed-file enumeration is missing, incomplete, or exceeds 20 files"
        )
    seen = set()
    for file in files:
        if not isinstance(file, dict) or file.get("status") not in {
            "added",
            "modified",
            "removed",
            "renamed",
            "copied",
            "changed",
        }:
            raise Blocked("Changed-file metadata is malformed")
        path = file.get("filename")
        paths = [path]
        if file["status"] in {"renamed", "copied"}:
            paths.append(file.get("previous_filename"))
        if not valid_path(path):
            raise Blocked("Changed-file path is malformed")
        if path in seen:
            raise Blocked("Changed-file enumeration contains duplicates")
        seen.add(path)
        for name in paths:
            if not valid_path(name) or name not in include or name in exclude:
                raise Blocked("A changed path is outside the approved scope")


def object_field(value, key):
    if not isinstance(value, dict) or not isinstance(value.get(key), dict):
        raise Blocked("GitHub event or PR metadata is malformed")
    return value[key]


def is_factory_pr(pr, policy):
    author = object_field(pr, "user")
    head = object_field(pr, "head")
    login, user_type, ref, body = (
        author.get("login"),
        author.get("type"),
        head.get("ref"),
        pr.get("body"),
    )
    if (
        not isinstance(login, str)
        or user_type not in {"User", "Bot"}
        or not isinstance(ref, str)
        or not isinstance(body, str)
    ):
        raise Blocked("PR provenance is unavailable")
    trusted = {name.lower() for name in policy["factoryBotLogins"]}
    marked = (
        ref.startswith("factory/continuously-green/")
        or "fc.continuously-green." in body
        or "factory-work-item.v1" in body
    )
    if user_type == "Bot" or marked or login.lower() in trusted:
        if (
            user_type != "Bot"
            or login.lower() not in trusted
            or not ref.startswith("factory/continuously-green/")
        ):
            raise Blocked("PR factory provenance is ambiguous or unconfigured")
        return True
    return False


def check_pr(api, event, policy, contract, schema):
    if not isinstance(event, dict) or not isinstance(event.get("pull_request"), dict):
        raise Blocked("A pull_request_target event is required")
    event_pr = event["pull_request"]
    number = event_pr.get("number")
    if not isinstance(number, int) or isinstance(number, bool) or number < 1:
        raise Blocked("PR number is malformed")
    event_head = object_field(event_pr, "head").get("sha")
    event_base = object_field(event_pr, "base").get("sha")
    event_repository = object_field(event, "repository")
    default_branch = event_repository.get("default_branch")
    event_repository_name = event_repository.get("full_name")
    if (
        not isinstance(default_branch, str)
        or not default_branch
        or not isinstance(event_repository_name, str)
        or event_repository_name.lower() != api.repository.lower()
    ):
        raise Blocked("Event repository identity is malformed")
    if not isinstance(event_head, str) or not SHA.fullmatch(event_head):
        raise Blocked("Event PR head is malformed")
    if not isinstance(event_base, str) or not SHA.fullmatch(event_base):
        raise Blocked("Event PR base is malformed")
    prefix = api.prefix
    pr = api.get(f"{prefix}/pulls/{number}")
    pr_head = object_field(pr, "head")
    pr_base = object_field(pr, "base")
    pr_repository = object_field(pr_base, "repo")
    if (
        pr.get("state") != "open"
        or pr_head.get("sha") != event_head
        or pr_base.get("sha") != event_base
        or not isinstance(pr_repository.get("full_name"), str)
        or pr_repository["full_name"].lower() != api.repository.lower()
        or pr_base.get("ref") != default_branch
    ):
        raise Blocked("PR or base/head changed since the event")
    if not is_factory_pr(pr, policy):
        if api.get(f"{prefix}/pulls/{number}") != pr:
            raise Blocked("PR changed during classification")
        return "Ordinary PR; factory guard does not apply."
    issue_number = issue_number_from_pr(pr.get("body"), api.repository)
    issue_path = f"{prefix}/issues/{issue_number}"
    issue = api.get(issue_path)
    item = extract_work_item(
        issue.get("body") if isinstance(issue, dict) else None, schema
    )
    include, exclude = validate_issue(issue, item, api.repository)
    api_area, alert_number = alert_identity(item, api.repository, contract)
    if item["correlationId"] not in pr["body"]:
        raise Blocked("PR body does not include the work-item correlation")
    comments = api.list_complete(f"{issue_path}/comments", 100)
    verify_approval(comments, policy, approval_command(item, event_head))
    files = api.list_complete(f"{prefix}/pulls/{number}/files", 20)
    verify_files(files, pr.get("changed_files"), include, exclude)
    alert_path = f"{prefix}/{api_area}/{quote(alert_number, safe='')}"
    alert = api.get(alert_path)
    if not isinstance(alert, dict) or alert.get("state") != "open":
        raise Blocked("Source alert is unavailable or not open")
    current_issue = api.get(issue_path)
    current_pr = api.get(f"{prefix}/pulls/{number}")
    current_head = object_field(current_pr, "head")
    current_base = object_field(current_pr, "base")
    if (
        not isinstance(current_issue, dict)
        or current_issue.get("state") != "open"
        or current_issue.get("body") != issue.get("body")
        or current_issue.get("labels") != issue.get("labels")
        or current_pr.get("state") != "open"
        or current_pr.get("body") != pr.get("body")
        or current_head.get("sha") != event_head
        or current_base.get("sha") != event_base
        or current_pr.get("changed_files") != pr.get("changed_files")
    ):
        raise Blocked("PR or work item changed during the check")
    return "Guard passed; rerun immediately before human merge."


def main():
    try:
        policy = validate_policy(load_json(POLICY))
        api = GitHub(os.environ.get("GITHUB_REPOSITORY"), os.environ.get("GH_TOKEN"))
        event_path = os.environ.get("GITHUB_EVENT_PATH")
        if not event_path:
            raise Blocked("GitHub event payload is unavailable")
        event = load_json(Path(event_path))
        if os.environ.get("GITHUB_EVENT_NAME") != "pull_request_target":
            raise Blocked("Unsupported event")
        result = check_pr(
            api, event, policy, load_json(CONTRACT), load_json(WORK_ITEM_SCHEMA)
        )
    except (Blocked, ValueError, KeyError, TypeError) as exc:
        print(f"Guard blocked: {exc}", file=sys.stderr)
        return 1
    print(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
