#!/usr/bin/env python3
"""Lint the Wyrm Sigma 2.1 detection pack.

Usage:
    python scripts/sigma-lint.py packaging/sigma

The linter intentionally depends only on PyYAML and the standard library so
it can run in CI before the project package is installed. It validates the
metadata, source names, identifiers and correlation references that Ocelli
relies on when it loads the pack.
"""
from __future__ import annotations

import argparse
import re
import sys
import uuid
from datetime import date, datetime
from pathlib import Path
from typing import Any, Iterable

try:
    import yaml
except ImportError:  # pragma: no cover - only runs without test extras
    print(
        "sigma-lint: PyYAML is required; install with "
        "`pip install -e '.[test]'`",
        file=sys.stderr,
    )
    raise SystemExit(2)

PRODUCT = "wyrm"
ALLOWED_SOURCES = frozenset(
    {
        "wyrm-ids",
        "wyrm-nids",
        "wyrm-nsm",
        "wyrm-vpn",
        "wyrm-honeypot",
        "wyrm-devices",
        "wyrm-health",
    }
)
VALID_STATUSES = frozenset(
    {"stable", "test", "experimental", "deprecated", "unsupported"}
)
VALID_LEVELS = frozenset(
    {"informational", "low", "medium", "high", "critical"}
)
VALID_CORRELATION_TYPES = frozenset(
    {"event_count", "value_count", "temporal", "temporal_ordered"}
)
CONDITION_KEYS = frozenset({"gt", "gte", "lt", "lte", "eq", "neq"})
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
TIMESPAN_RE = re.compile(r"^[1-9]\d*[smhd]$")
TAG_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]*$")


def _document_label(path: Path, index: int) -> str:
    return f"{path}: document {index}"


def _rule_files(paths: Iterable[Path], errors: list[str]) -> list[Path]:
    files: list[Path] = []
    for path in paths:
        if path.is_dir():
            files.extend(path.rglob("*.yml"))
            files.extend(path.rglob("*.yaml"))
        elif path.is_file():
            if path.suffix not in {".yml", ".yaml"}:
                errors.append(f"{path}: not a .yml or .yaml file")
            else:
                files.append(path)
        else:
            errors.append(f"{path}: path does not exist")
    return sorted(set(files), key=str)


def _load_documents(
    paths: Iterable[Path],
) -> tuple[list[Path], list[tuple[Path, int, dict[str, Any]]], list[str]]:
    errors: list[str] = []
    files = _rule_files(paths, errors)
    if not files and not errors:
        errors.append("no Sigma rule files found")
    documents: list[tuple[Path, int, dict[str, Any]]] = []
    for path in files:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            errors.append(f"{path}: cannot read file: {exc}")
            continue
        try:
            loaded = list(yaml.safe_load_all(text))
        except (yaml.YAMLError, ValueError) as exc:
            errors.append(f"{path}: invalid YAML: {exc}")
            continue
        for index, document in enumerate(loaded, 1):
            if document is None:
                continue
            if not isinstance(document, dict):
                errors.append(
                    f"{_document_label(path, index)}: document must be a mapping"
                )
                continue
            documents.append((path, index, document))
    return files, documents, errors


def _non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _string_list(value: Any) -> bool:
    return (
        isinstance(value, list)
        and bool(value)
        and all(_non_empty_str(item) for item in value)
    )


def _normalized_date(value: Any) -> str | None:
    if isinstance(value, datetime):
        value = value.date()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, str):
        return value
    return None


def _parsed_uuid(value: Any) -> uuid.UUID | None:
    if not isinstance(value, str):
        return None
    try:
        return uuid.UUID(value)
    except (ValueError, AttributeError):
        return None


def _validate_common(
    document: dict[str, Any],
    label: str,
    errors: list[str],
) -> tuple[str | None, uuid.UUID | None]:
    raw_id = document.get("id")
    parsed_id = _parsed_uuid(raw_id)
    if parsed_id is None:
        errors.append(f"{label}: 'id' must be a UUID")
    elif parsed_id.version != 4:
        errors.append(f"{label}: 'id' must be a version 4 UUID")

    title = document.get("title")
    if not _non_empty_str(title):
        errors.append(f"{label}: missing non-empty string 'title'")
        title = None
    elif len(title) > 256:
        errors.append(f"{label}: 'title' exceeds 256 characters")

    status = document.get("status")
    if not isinstance(status, str) or status not in VALID_STATUSES:
        errors.append(
            f"{label}: 'status' must be one of "
            f"{', '.join(sorted(VALID_STATUSES))}"
        )

    raw_date = _normalized_date(document.get("date"))
    if raw_date is None or not DATE_RE.match(raw_date):
        errors.append(f"{label}: 'date' must use YYYY-MM-DD")
    else:
        try:
            datetime.strptime(raw_date, "%Y-%m-%d")
        except ValueError:
            errors.append(f"{label}: 'date' is not a valid calendar date")

    tags = document.get("tags")
    if not _string_list(tags):
        errors.append(f"{label}: 'tags' must be a non-empty list of strings")
    else:
        for tag in tags:
            if not TAG_RE.match(tag):
                errors.append(f"{label}: invalid tag {tag!r}")

    description = document.get("description")
    if not _non_empty_str(description):
        errors.append(f"{label}: missing non-empty string 'description'")
    elif len(description) > 65535:
        errors.append(f"{label}: 'description' exceeds 65535 characters")

    if not _non_empty_str(document.get("author")):
        errors.append(f"{label}: missing non-empty string 'author'")

    level = document.get("level")
    if not isinstance(level, str) or level not in VALID_LEVELS:
        errors.append(
            f"{label}: 'level' must be one of "
            f"{', '.join(sorted(VALID_LEVELS))}"
        )

    for key in ("references", "falsepositives"):
        if key in document and not _string_list(document[key]):
            errors.append(f"{label}: '{key}' must be a non-empty list of strings")

    name = document.get("name")
    if name is not None and not _non_empty_str(name):
        errors.append(f"{label}: 'name' must be a non-empty string")
        name = None
    return name, parsed_id


def _validate_atomic(
    document: dict[str, Any],
    label: str,
    errors: list[str],
) -> None:
    logsource = document.get("logsource")
    if not isinstance(logsource, dict):
        errors.append(f"{label}: atomic rule requires a 'logsource' mapping")
    else:
        if logsource.get("product") != PRODUCT:
            errors.append(f"{label}: 'logsource.product' must be '{PRODUCT}'")
        service = logsource.get("service")
        if not isinstance(service, str) or service not in ALLOWED_SOURCES:
            errors.append(
                f"{label}: unknown logsource service {service!r}; allowed: "
                f"{', '.join(sorted(ALLOWED_SOURCES))}"
            )

    detection = document.get("detection")
    if not isinstance(detection, dict):
        errors.append(f"{label}: atomic rule requires a 'detection' mapping")
        return
    condition = detection.get("condition")
    if isinstance(condition, list):
        if not condition or not all(_non_empty_str(item) for item in condition):
            errors.append(
                f"{label}: 'detection.condition' list must contain non-empty strings"
            )
    elif not _non_empty_str(condition):
        errors.append(f"{label}: 'detection.condition' must be a non-empty string")
    if not any(key != "condition" for key in detection):
        errors.append(f"{label}: 'detection' has no search identifier")


def _validate_condition(
    condition: Any,
    correlation_type: str,
    label: str,
    errors: list[str],
) -> None:
    if not isinstance(condition, dict):
        errors.append(f"{label}: 'correlation.condition' must be a mapping")
        return
    thresholds = CONDITION_KEYS & condition.keys()
    if len(thresholds) != 1:
        errors.append(
            f"{label}: 'correlation.condition' needs exactly one of "
            f"{', '.join(sorted(CONDITION_KEYS))}"
        )
    for key in thresholds:
        value = condition[key]
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            errors.append(
                f"{label}: 'correlation.condition.{key}' must be a non-negative integer"
            )
    if correlation_type == "value_count":
        if not _non_empty_str(condition.get("field")):
            errors.append(
                f"{label}: value_count condition requires a non-empty 'field'"
            )
        allowed = CONDITION_KEYS | {"field"}
    else:
        allowed = CONDITION_KEYS
    unexpected = set(condition) - allowed
    if unexpected:
        errors.append(
            f"{label}: unexpected correlation condition keys: "
            f"{', '.join(sorted(str(key) for key in unexpected))}"
        )


def _validate_correlation(
    document: dict[str, Any],
    label: str,
    errors: list[str],
) -> dict[str, Any] | None:
    correlation = document.get("correlation")
    if not isinstance(correlation, dict):
        errors.append(f"{label}: 'correlation' must be a mapping")
        return None

    correlation_type = correlation.get("type")
    if not isinstance(correlation_type, str) or correlation_type not in VALID_CORRELATION_TYPES:
        errors.append(
            f"{label}: unknown correlation type {correlation_type!r}; allowed: "
            f"{', '.join(sorted(VALID_CORRELATION_TYPES))}"
        )

    rules = correlation.get("rules")
    if not isinstance(rules, list) or len(rules) < 2:
        errors.append(
            f"{label}: correlation must reference at least two rules"
        )
    elif not all(_non_empty_str(rule) for rule in rules):
        errors.append(
            f"{label}: 'correlation.rules' must be a list of rule names or ids"
        )
    elif len(set(rules)) != len(rules):
        errors.append(f"{label}: 'correlation.rules' contains duplicates")

    group_by = correlation.get("group-by")
    if not _string_list(group_by):
        errors.append(
            f"{label}: 'correlation.group-by' must be a non-empty list of fields"
        )
    elif len(set(group_by)) != len(group_by):
        errors.append(f"{label}: 'correlation.group-by' contains duplicates")

    timespan = correlation.get("timespan")
    if not isinstance(timespan, str) or not TIMESPAN_RE.match(timespan):
        errors.append(
            f"{label}: 'correlation.timespan' must look like 30s, 5m, 1h or 1d"
        )

    condition = correlation.get("condition")
    if condition is not None:
        if correlation_type in VALID_CORRELATION_TYPES:
            _validate_condition(condition, correlation_type, label, errors)
    elif correlation_type in {"event_count", "value_count"}:
        errors.append(
            f"{label}: {correlation_type} correlation requires a condition"
        )
    return correlation


def validate_documents(
    documents: list[tuple[Path, int, dict[str, Any]]],
) -> list[str]:
    errors: list[str] = []
    ids: dict[str, str] = {}
    titles: dict[str, str] = {}
    names: dict[str, str] = {}
    references: list[tuple[str, dict[str, Any], str | None, uuid.UUID | None]] = []

    for path, index, document in documents:
        label = _document_label(path, index)
        is_correlation = "correlation" in document
        if is_correlation and (
            "logsource" in document or "detection" in document
        ):
            errors.append(
                f"{label}: correlation rules must not define logsource or detection"
            )

        name, parsed_id = _validate_common(document, label, errors)

        title = document.get("title")
        if _non_empty_str(title):
            if title in titles:
                errors.append(
                    f"{label}: duplicate title {title!r} "
                    f"(also used by {titles[title]})"
                )
            else:
                titles[title] = label

        if parsed_id is not None:
            normalized_id = str(parsed_id)
            if normalized_id in ids:
                errors.append(
                    f"{label}: duplicate id {normalized_id} "
                    f"(also used by {ids[normalized_id]})"
                )
            else:
                ids[normalized_id] = label

        if name is not None:
            if name in names:
                errors.append(
                    f"{label}: duplicate name {name!r} "
                    f"(also used by {names[name]})"
                )
            else:
                names[name] = label

        if is_correlation:
            correlation = _validate_correlation(document, label, errors)
            if correlation is not None:
                references.append((label, correlation, name, parsed_id))
        else:
            _validate_atomic(document, label, errors)

    known_names = set(names)
    known_ids = set(ids)
    for label, correlation, own_name, own_id in references:
        refs = correlation.get("rules")
        if not isinstance(refs, list):
            continue
        for reference in refs:
            if not _non_empty_str(reference):
                continue
            normalized = _parsed_uuid(reference)
            resolves = reference in known_names or reference in known_ids
            if normalized is not None:
                resolves = resolves or str(normalized) in known_ids
            if not resolves:
                errors.append(
                    f"{label}: correlation rule reference {reference!r} "
                    "does not match a rule name or id in the pack"
                )
            if reference in {own_name, str(own_id) if own_id else None}:
                errors.append(
                    f"{label}: correlation rule must not reference itself"
                )
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate the Wyrm Sigma detection pack."
    )
    parser.add_argument(
        "paths",
        nargs="+",
        type=Path,
        help="Sigma pack directory or individual .yml/.yaml files",
    )
    args = parser.parse_args(argv)

    files, documents, errors = _load_documents(args.paths)
    errors.extend(validate_documents(documents))
    if errors:
        for error in errors:
            print(f"sigma-lint: {error}", file=sys.stderr)
        print(f"sigma-lint: FAILED with {len(errors)} error(s)", file=sys.stderr)
        return 1

    rule_count = sum(1 for _, _, doc in documents if "correlation" not in doc)
    correlation_count = len(documents) - rule_count
    print(
        f"sigma-lint: OK - {rule_count} rules, "
        f"{correlation_count} correlations, {len(files)} files"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
