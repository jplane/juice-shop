#!/usr/bin/env python3
"""Build a minimized security-alert work item using the shared factory contract."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import unicodedata
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit


SCENARIO = "continuously-green"
SUPPORTED_KINDS = {"code-scanning-alert", "dependabot-alert"}
SEVERITY_PRIORITIES = {
    "critical": "urgent",
    "high": "high",
    "moderate": "normal",
    "medium": "normal",
    "low": "low",
}


def _default_contract_path() -> Path:
    for parent in Path(__file__).resolve().parents:
        target_contract = parent / ".github/factory/contracts/factory-contract.json"
        catalog_contract = parent / "shared/factory-contract.json"
        if target_contract.is_file():
            return target_contract
        if catalog_contract.is_file():
            return catalog_contract
    raise FileNotFoundError(
        "factory contract not found; expected "
        ".github/factory/contracts/factory-contract.json"
    )


def load_contract(path: str | Path | None = None) -> dict[str, Any]:
    contract_path = Path(path) if path is not None else _default_contract_path()
    return json.loads(contract_path.read_text(encoding="utf-8"))


def _validate_contract(contract: dict[str, Any]) -> None:
    correlation = contract.get("correlation", {})
    if correlation.get("format") != "fc.<scenario>.<source-kind>.<12-lowercase-hex>":
        raise ValueError("unsupported factory correlation format")
    if correlation.get("digest") != "first 12 lowercase hex characters of SHA-256":
        raise ValueError("unsupported factory correlation digest")
    if correlation.get("input") != (
        "NUL-delimited UTF-8 tuple: lowercase(host/repository), scenario, "
        "source-kind, NFKC-normalized trimmed stable source key"
    ):
        raise ValueError("unsupported factory correlation input")


def correlation_id(
    contract: dict[str, Any],
    host: str,
    repository: str,
    source_kind: str,
    stable_source_key: str,
) -> str:
    _validate_contract(contract)
    host = host.strip().lower()
    repository = repository.strip().lower()
    source_key = unicodedata.normalize("NFKC", stable_source_key).strip()
    if not host or not re.fullmatch(r"[^/\s]+/[^/\s]+", repository):
        raise ValueError("host and owner/repository are required")
    if SCENARIO not in contract.get("scenarioIds", []):
        raise ValueError("continuously-green is not present in the shared contract")
    if source_kind not in SUPPORTED_KINDS or source_kind not in contract.get(
        "sourceKinds", []
    ):
        raise ValueError(f"unsupported security source kind: {source_kind}")
    if not source_key or "\0" in source_key:
        raise ValueError("stable source key must be nonempty and contain no NUL")

    identity = "\0".join(
        (f"{host}/{repository}", SCENARIO, source_kind, source_key)
    ).encode("utf-8")
    suffix = hashlib.sha256(identity).hexdigest()[:12]
    return f"fc.{SCENARIO}.{source_kind}.{suffix}"


def _labels_for(contract: dict[str, Any], kind: str) -> list[str]:
    label_contract = contract["labelContract"]
    labels = [
        label_contract["managed"],
        f'{label_contract["scenarioPrefix"]}{SCENARIO}',
        f'{label_contract["stagePrefix"]}queue',
        f'{label_contract["statePrefix"]}proposed',
        f'{label_contract["kindPrefix"]}{kind}',
    ]
    if not set(contract["stages"]).issuperset({"queue"}):
        raise ValueError("queue stage is not present in the shared contract")
    if not set(contract["states"]).issuperset({"proposed"}):
        raise ValueError("proposed state is not present in the shared contract")
    return labels


def _paths(paths: list[str], maximum: int) -> list[str]:
    normalized: list[str] = []
    for raw_path in paths:
        if (
            not raw_path
            or "\0" in raw_path
            or "\\" in raw_path
            or any(ord(char) < 0x20 for char in raw_path)
        ):
            raise ValueError("affected paths must be nonempty repository-relative paths")
        path = PurePosixPath(raw_path.strip())
        if (
            path.is_absolute()
            or any(part in {"", ".", ".."} for part in path.parts)
            or path.as_posix() != raw_path.strip()
        ):
            raise ValueError("affected paths must be normalized repository-relative paths")
        if path.as_posix() not in normalized:
            normalized.append(path.as_posix())
    if len(normalized) > maximum:
        raise ValueError(f"at most {maximum} affected paths are allowed")
    return normalized


def _validate_source_url(
    host: str, repository: str, kind: str, alert_number: str, source_url: str
) -> None:
    parsed = urlsplit(source_url)
    expected_area = {
        "code-scanning-alert": "code-scanning",
        "dependabot-alert": "dependabot",
    }[kind]
    expected_path = f"/{repository}/security/{expected_area}/{alert_number}"
    if (
        parsed.scheme != "https"
        or parsed.hostname is None
        or parsed.hostname.lower() != host.lower()
        or parsed.path.rstrip("/").lower() != expected_path.lower()
        or parsed.query
        or parsed.fragment
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError("source URL must identify the selected alert in this repository")


def _valid_timestamp(value: str) -> str:
    try:
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("observed-at must be an ISO 8601 date-time") from exc
    if timestamp.tzinfo is None:
        raise ValueError("observed-at must include a timezone")
    return value


def build_intake(
    *,
    contract: dict[str, Any],
    host: str,
    repository: str,
    source_kind: str,
    alert_number: str,
    status: str,
    severity: str,
    source_url: str,
    observed_at: str,
    affected_paths: list[str],
    existing_correlation_ids: set[str] | None = None,
    secret_exposure: bool = False,
) -> dict[str, Any]:
    """Return a queue candidate or a non-publishing stop decision.

    The function accepts only an allowlist of alert metadata; callers must not
    pass descriptions, code snippets, advisory text, or secret values.
    ``existing_correlation_ids`` must come from a complete bounded issue
    enumeration. This snapshot check cannot make remote issue creation atomic.
    """
    if secret_exposure:
        return {
            "action": "incident-response",
            "reason": "possible-active-secret",
        }

    if status != "open":
        return {
            "action": "not-open" if status in {"fixed", "dismissed"} else "unknown",
            "reason": "source-not-open" if status in {"fixed", "dismissed"} else "unrecognized-source-status",
        }

    if not alert_number.isascii() or not alert_number.isdecimal() or int(alert_number) < 1:
        raise ValueError("alert number must be a positive decimal integer")
    if source_kind not in SUPPORTED_KINDS:
        raise ValueError(f"unsupported security source kind: {source_kind}")

    repository = repository.strip().lower()
    host = host.strip().lower()
    _validate_source_url(host, repository, source_kind, alert_number, source_url)
    observed_at = _valid_timestamp(observed_at)
    maximum_paths = contract.get("bounds", {}).get("pathsPerWorkItem")
    if not isinstance(maximum_paths, int) or maximum_paths < 1:
        raise ValueError("shared contract has no valid pathsPerWorkItem bound")
    include_paths = _paths(affected_paths, maximum_paths)
    if not include_paths:
        return {
            "action": "blocked",
            "reason": "no-bounded-affected-path",
        }

    correlation = correlation_id(
        contract, host, repository, source_kind, alert_number
    )
    existing = existing_correlation_ids or set()
    if correlation in existing:
        return {
            "action": "duplicate",
            "correlationId": correlation,
        }

    priority = SEVERITY_PRIORITIES.get(severity.strip().lower(), "unassigned")
    item = {
        "schemaVersion": "1.0",
        "correlationId": correlation,
        "scenario": SCENARIO,
        "kind": source_kind,
        "title": f"Review {source_kind} #{alert_number}",
        "owner": None,
        "priority": priority,
        "source": {
            "kind": source_kind,
            "locator": source_url,
            "observedAt": observed_at,
        },
        "stage": "queue",
        "state": "proposed",
        "blockingReason": None,
        "createdAt": observed_at,
        "updatedAt": observed_at,
        "scope": {
            "repository": repository,
            "includePaths": include_paths,
            "excludePaths": [],
        },
        "acceptanceCriteria": [
            "Re-read the source alert and confirm it remains open.",
            "Prepare only a bounded fix for the listed paths or record a blocker.",
            "Run applicable deterministic checks and a supported rescan; unavailable results remain unknown.",
            "Obtain human review; do not merge, dismiss, or suppress the alert.",
        ],
        "decision": None,
        "approvals": [],
        "evidenceIds": [],
    }
    return {
        "action": "queue",
        "correlationId": correlation,
        "labels": _labels_for(contract, source_kind),
        "workItem": item,
    }


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--contract", help="explicit shared contract JSON path")
    parser.add_argument("--host", required=True)
    parser.add_argument("--repository", required=True, help="owner/repository")
    parser.add_argument("--kind", required=True, choices=sorted(SUPPORTED_KINDS))
    parser.add_argument("--alert-number", required=True)
    parser.add_argument("--status", required=True)
    parser.add_argument("--severity", required=True)
    parser.add_argument("--source-url", required=True)
    parser.add_argument("--observed-at", required=True)
    parser.add_argument("--path", action="append", default=[])
    parser.add_argument("--existing-correlation", action="append", default=[])
    parser.add_argument("--secret-exposure", action="store_true")
    return parser.parse_args()


def main() -> None:
    args = _parse_args()
    result = build_intake(
        contract=load_contract(args.contract),
        host=args.host,
        repository=args.repository,
        source_kind=args.kind,
        alert_number=args.alert_number,
        status=args.status,
        severity=args.severity,
        source_url=args.source_url,
        observed_at=args.observed_at,
        affected_paths=args.path,
        existing_correlation_ids=set(args.existing_correlation),
        secret_exposure=args.secret_exposure,
    )
    print(json.dumps(result, ensure_ascii=False, separators=(",", ":")))


if __name__ == "__main__":
    main()
