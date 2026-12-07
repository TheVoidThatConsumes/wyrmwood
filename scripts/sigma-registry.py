#!/usr/bin/env python3
"""Build or check the Wyrm Sigma content registry.

Usage:
    python scripts/sigma-registry.py --write packaging/sigma
    python scripts/sigma-registry.py --check packaging/sigma

The registry pins every rule/correlation by UUID, source, file SHA-256 and
fixture; it records ownership, compatibility and deprecation. The pack hash
covers all rule files and the fixtures file. No secret or raw corpus data.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import uuid
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError:  # pragma: no cover
    print("sigma-registry: PyYAML is required (install .[test])", file=sys.stderr)
    raise SystemExit(2)

VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
PACK_VERSION = "1.0.0"
PACK_CREATED = "2026-12-07"
SIGMA_VERSION = "2.1"
EVENT_SCHEMA_VERSION = 1
DUPLICATE_POLICY = (
    "Ocelli must not re-implement the atomic wyrm-* rules; it evaluates this "
    "pack and owns cross-source correlation and case workflow."
)


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _sha_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _sha_file(path: Path) -> str:
    return _sha_bytes(path.read_bytes())


def _docs(pack: Path) -> tuple[list[dict], list[dict], list[Path]]:
    files = sorted(
        [*pack.glob("rules/*.yml"), *pack.glob("rules/*.yaml"),
         *pack.glob("correlations/*.yml"), *pack.glob("correlations/*.yaml")],
        key=str,
    )
    rules: list[dict] = []
    correlations: list[dict] = []
    for path in files:
        for document in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            if not isinstance(document, dict):
                continue
            if "correlation" in document:
                correlations.append((path, document))  # type: ignore[arg-type]
            else:
                rules.append((path, document))  # type: ignore[arg-type]
    return rules, correlations, files  # type: ignore[return-value]


def _fixtures(pack: Path, pack_id: str) -> tuple[dict, str]:
    path = pack / "fixtures" / "events.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SystemExit(f"sigma-registry: cannot read fixtures: {exc}")
    if not isinstance(data, dict):
        raise SystemExit("sigma-registry: fixtures must be a JSON object")
    data["pack_id"] = pack_id
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return data, _sha_file(path)


def _build(pack: Path) -> dict:
    existing: dict = {}
    manifest_path = pack / "pack.json"
    if manifest_path.exists():
        try:
            existing = json.loads(manifest_path.read_text(encoding="utf-8"))
        except ValueError:
            existing = {}
    pack_id = str(existing.get("pack_id") or uuid.uuid4())
    created = str(existing.get("created") or PACK_CREATED)
    version = str(existing.get("version") or PACK_VERSION)

    rules_docs, corr_docs, files = _docs(pack)
    fixtures, fixtures_sha = _fixtures(pack, pack_id)

    file_entries = [
        {"path": str(path.relative_to(pack)), "sha256": _sha_file(path)}
        for path in files
    ]
    file_hash = {
        str(path.relative_to(pack)): _sha_file(path) for path in files
    }

    rules: list[dict] = []
    for path, document in rules_docs:
        rel = str(path.relative_to(pack))
        rules.append(
            {
                "id": str(document.get("id")),
                "name": str(document.get("name") or ""),
                "title": str(document.get("title") or ""),
                "level": str(document.get("level") or ""),
                "status": str(document.get("status") or ""),
                "source": str((document.get("logsource") or {}).get("service") or ""),
                "file": rel,
                "sha256": file_hash[rel],
                "owner": "wyrmwood",
                "fixture": "fixtures/events.json",
            }
        )
    rules.sort(key=lambda item: (item["source"], item["name"], item["id"]))

    correlations: list[dict] = []
    for path, document in corr_docs:
        rel = str(path.relative_to(pack))
        correlation = document.get("correlation") or {}
        correlations.append(
            {
                "id": str(document.get("id")),
                "name": str(document.get("name") or ""),
                "title": str(document.get("title") or ""),
                "type": str(correlation.get("type") or ""),
                "file": rel,
                "sha256": file_hash[rel],
                "owner": "ocelli",
                "fixture": "fixtures/events.json",
            }
        )
    correlations.sort(key=lambda item: (item["type"], item["name"], item["id"]))

    for rule in rules:
        fixture = fixtures.get("fixtures", {}).get(rule["id"])
        if not isinstance(fixture, dict):
            raise SystemExit(f"sigma-registry: missing fixture {rule['id']}")
        for key in ("positive", "negative"):
            event = fixture.get(key)
            if not isinstance(event, dict) or event.get("source") != rule["source"]:
                raise SystemExit(
                    f"sigma-registry: {rule['id']} {key} fixture source mismatch"
                )
    for correlation in correlations:
        fixture = fixtures.get("correlations", {}).get(correlation["id"])
        if not isinstance(fixture, dict):
            raise SystemExit(
                f"sigma-registry: missing correlation fixture {correlation['id']}"
            )
        if not isinstance(fixture.get("events"), list) or len(fixture["events"]) < 2:
            raise SystemExit(
                f"sigma-registry: correlation fixture {correlation['id']} needs events"
            )

    pack_sha = _sha_bytes(
        _canonical(
            {
                "files": sorted(file_entries, key=lambda item: item["path"]),
                "fixtures_sha256": fixtures_sha,
                "rules": sorted(rule["id"] for rule in rules),
                "correlations": sorted(item["id"] for item in correlations),
            }
        ).encode("utf-8")
    )
    return {
        "schema_version": 1,
        "pack_id": pack_id,
        "name": "wyrmwood-sigma",
        "version": version,
        "created": created,
        "sigma_version": SIGMA_VERSION,
        "event_schema_version": EVENT_SCHEMA_VERSION,
        "content_owner": "wyrmwood",
        "evaluation_owner": "ocelli",
        "duplicate_policy": DUPLICATE_POLICY,
        "compatibility": {
            "wyrm": ">=0.3.0",
            "ocelli_event_schema": 1,
            "sigma": SIGMA_VERSION,
        },
        "files": sorted(file_entries, key=lambda item: item["path"]),
        "rules": rules,
        "correlations": correlations,
        "fixtures": "fixtures/events.json",
        "fixtures_sha256": fixtures_sha,
        "deprecated": [],
        "pack_sha256": pack_sha,
    }


def _validate_manifest(manifest: dict) -> list[str]:
    errors: list[str] = []
    try:
        if uuid.UUID(str(manifest.get("pack_id"))).version != 4:
            errors.append("pack_id must be UUID4")
    except (ValueError, TypeError):
        errors.append("pack_id must be a UUID")
    if not VERSION_RE.fullmatch(str(manifest.get("version") or "")):
        errors.append("version must be semver")
    if manifest.get("sigma_version") != SIGMA_VERSION:
        errors.append("sigma_version must be 2.1")
    if manifest.get("event_schema_version") != 1:
        errors.append("event_schema_version must be 1")
    if manifest.get("content_owner") != "wyrmwood":
        errors.append("content_owner must be wyrmwood")
    if manifest.get("evaluation_owner") != "ocelli":
        errors.append("evaluation_owner must be ocelli")
    if not str(manifest.get("duplicate_policy") or "").strip():
        errors.append("duplicate_policy is required")
    for rule in manifest.get("rules", []):
        if rule.get("owner") != "wyrmwood":
            errors.append(f"rule {rule.get('id')} owner must be wyrmwood")
    for correlation in manifest.get("correlations", []):
        if correlation.get("owner") != "ocelli":
            errors.append(
                f"correlation {correlation.get('id')} owner must be ocelli"
            )
    for entry in manifest.get("deprecated", []):
        if not isinstance(entry, dict) or not entry.get("id"):
            errors.append("deprecated entries need id/date/reason")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("pack", type=Path)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--write", action="store_true")
    action.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if not args.pack.is_dir():
        print(f"sigma-registry: not a directory: {args.pack}", file=sys.stderr)
        return 2
    manifest = _build(args.pack)
    errors = _validate_manifest(manifest)
    if errors:
        print("sigma-registry: " + "; ".join(errors), file=sys.stderr)
        return 1
    path = args.pack / "pack.json"
    if args.write:
        path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        print(
            f"sigma-registry: wrote {path} "
            f"({len(manifest['rules'])} rules, "
            f"{len(manifest['correlations'])} correlations)"
        )
        return 0
    try:
        current = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"sigma-registry: cannot read {path}: {exc}", file=sys.stderr)
        return 1
    if current != manifest:
        print(
            "sigma-registry: pack.json is stale; run "
            f"`python scripts/sigma-registry.py --write {args.pack}`",
            file=sys.stderr,
        )
        return 1
    print(
        f"sigma-registry: OK - {len(manifest['rules'])} rules, "
        f"{len(manifest['correlations'])} correlations, "
        f"pack_sha256={manifest['pack_sha256'][:16]}…"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
