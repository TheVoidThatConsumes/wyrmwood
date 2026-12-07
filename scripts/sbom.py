#!/usr/bin/env python3
"""Generate a deterministic offline SBOM for Wyrmwood.

Usage:
    python scripts/sbom.py --format spdx --output dist/wyrm.spdx.json
    python scripts/sbom.py --format cyclonedx --output dist/wyrm.cdx.json

The generator is stdlib-only and never touches the network. Package versions
come from requirements.lock when it is present, falling back to installed
distribution metadata; installed metadata supplies a dependency license only
for the exact pinned version. Project identity comes from pyproject.toml and
falls back to installed metadata.

Output is sorted and byte-for-byte reproducible for the same inputs. SPDX's
mandatory creation timestamp uses SOURCE_DATE_EPOCH when set and a fixed epoch
placeholder otherwise, so two runs do not differ just because they ran at
different times. No secrets, environment paths or host details are emitted.
"""
from __future__ import annotations

import argparse
import datetime as _datetime
import importlib.metadata as _metadata
import json
import os
import re
import sys
import uuid
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_REQUIREMENTS = ROOT / "requirements.lock"
PROJECT_NAME = "wyrm"
TOOL_NAME = "wyrm-sbom"
TOOL_VERSION = "1"
UNKNOWN_VERSION = "0.0.0+unknown"
NOASSERTION = "NOASSERTION"

_REQUIREMENT_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)"
    r"(?:\[[^\]]+\])?\s*==\s*(?P<version>[^\s;]+)"
)
_SPDX_LICENSE_RE = re.compile(r"^[A-Za-z0-9.+()-]+$")
_SPDX_AMBIGUOUS = {"BSD", "GPL", "LGPL", "AGPL", "PUBLIC-DOMAIN"}


def _canonical_name(value: str) -> str:
    """PEP 503-style normalization, used for sorting and deduplication."""
    return re.sub(r"[-_.]+", "-", value.strip().lower())


def _clean_text(value: Any, *, limit: int = 200) -> str | None:
    if value is None:
        return None
    text = " ".join(str(value).split())
    if not text:
        return None
    if text.upper() in {"UNKNOWN", "NONE", "NOASSERTION"}:
        return None
    return text[:limit]


def _read_pyproject() -> dict[str, Any]:
    path = ROOT / "pyproject.toml"
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return {}

    try:
        import tomllib  # Python 3.11+
    except ImportError:  # pragma: no cover - exercised on Python 3.10
        return _read_pyproject_fallback(text)

    try:
        document = tomllib.loads(text)
    except (ValueError, tomllib.TOMLDecodeError):
        return {}
    project = document.get("project")
    return project if isinstance(project, dict) else {}


def _read_pyproject_fallback(text: str) -> dict[str, Any]:
    """Minimal [project] reader for Python 3.10 (no tomllib in stdlib)."""
    result: dict[str, Any] = {}
    in_project = False
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("["):
            in_project = line == "[project]"
            continue
        if not in_project:
            continue
        match = re.match(r"^([A-Za-z0-9_-]+)\s*=\s*(.+)$", line)
        if not match:
            continue
        key, value = match.group(1), match.group(2).strip()
        if key not in {"name", "version", "license"}:
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            result[key] = value[1:-1]
    return result


def _license_from_metadata(meta: Any) -> str | None:
    if meta is None:
        return None
    try:
        for key in ("License-Expression", "License"):
            value = _clean_text(meta.get(key), limit=100)
            if value and len(value) <= 80:
                return value
        for classifier in meta.get_all("Classifier") or []:
            value = _clean_text(classifier)
            if value and value.startswith("License ::"):
                return value.rsplit("::", 1)[-1].strip() or None
    except (AttributeError, KeyError, ValueError):
        return None
    return None


def _installed_distribution(name: str):
    try:
        return _metadata.distribution(name)
    except (_metadata.PackageNotFoundError, KeyError, ValueError):
        return None


def _project_info() -> dict[str, str | None]:
    """Project identity: pyproject first, installed metadata as fallback."""
    project = _read_pyproject()
    pyproject_license = project.get("license")
    info: dict[str, str | None] = {
        "name": _clean_text(project.get("name")) or None,
        "version": _clean_text(project.get("version")) or None,
        "license": (
            _clean_text(pyproject_license)
            if isinstance(pyproject_license, str)
            else None
        ),
    }

    distribution = _installed_distribution(PROJECT_NAME)
    if distribution is not None:
        try:
            meta = distribution.metadata
            if not info["name"] and meta is not None:
                info["name"] = _clean_text(meta.get("Name"))
            if not info["version"]:
                info["version"] = _clean_text(distribution.version)
            if not info["license"]:
                info["license"] = _license_from_metadata(meta)
        except (AttributeError, KeyError, ValueError):
            pass

    info["name"] = info["name"] or PROJECT_NAME
    info["version"] = info["version"] or UNKNOWN_VERSION
    return info


def _locked_requirements(path: Path) -> list[tuple[str, str]] | None:
    """Return (name, version) pairs, or None when the lock file is absent."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None

    requirements: list[tuple[str, str]] = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        match = _REQUIREMENT_RE.match(line)
        if match:
            requirements.append((match.group("name"), match.group("version")))
    return sorted(requirements, key=lambda item: (_canonical_name(item[0]), item[1]))


def _all_installed() -> list[dict[str, Any]]:
    found: dict[tuple[str, str], str | None] = {}
    for distribution in _metadata.distributions():
        try:
            meta = distribution.metadata
            name = _clean_text(meta.get("Name")) if meta is not None else None
            version = _clean_text(distribution.version)
        except (AttributeError, KeyError, ValueError):
            continue
        if not name or not version:
            continue
        found[(name, version)] = _license_from_metadata(meta)
    return [
        {"name": name, "version": version, "license": license_value}
        for (name, version), license_value in found.items()
    ]


def _package_records(requirements_path: Path | None) -> list[dict[str, Any]]:
    project = _project_info()
    project_key = _canonical_name(project["name"] or PROJECT_NAME)

    locked = None if requirements_path is None else _locked_requirements(requirements_path)
    records: dict[tuple[str, str], dict[str, Any]] = {}

    if locked is not None:
        for name, locked_version in locked:
            if _canonical_name(name) == project_key:
                continue
            distribution = _installed_distribution(name)
            installed_version = None
            license_value = None
            if distribution is not None:
                try:
                    meta = distribution.metadata
                    installed_version = _clean_text(distribution.version)
                    # Only assert a license when the installed artifact is the
                    # exact version pinned by the lock. Otherwise the SBOM would
                    # claim a license for bytes it did not inspect.
                    if installed_version == locked_version:
                        license_value = _license_from_metadata(meta)
                except (AttributeError, KeyError, ValueError):
                    installed_version = None
                    license_value = None
            records[(_canonical_name(name), locked_version)] = {
                "name": name,
                "version": locked_version,
                "license": license_value,
                "source": "requirements.lock",
                "locked_version": locked_version,
                "installed_version": installed_version,
            }
    else:
        for item in _all_installed():
            name = item["name"]
            if _canonical_name(name) == project_key:
                continue
            key = (_canonical_name(name), item["version"])
            records[key] = {
                "name": name,
                "version": item["version"],
                "license": item["license"],
                "source": "installed",
                "locked_version": None,
                "installed_version": item["version"],
            }

    return [
        records[key]
        for key in sorted(records, key=lambda item: (item[0], item[1]))
    ]


def _purl(name: str, version: str) -> str:
    return f"pkg:pypi/{_canonical_name(name)}@{version}"


def _spdx_id(name: str, version: str) -> str:
    raw = f"SPDXRef-Package-{name}-{version}"
    return re.sub(r"[^A-Za-z0-9.-]+", "-", raw)


def _spdx_license(value: str | None) -> str:
    if not value:
        return NOASSERTION
    normalized = " ".join(value.split())
    if normalized.lower() == "mit license":
        return "MIT"
    for token in re.split(r"\s+(AND|OR|WITH)\s+", normalized):
        if token in {"AND", "OR", "WITH"}:
            continue
        if (
            not _SPDX_LICENSE_RE.fullmatch(token)
            or token.upper() in _SPDX_AMBIGUOUS
        ):
            return NOASSERTION
    return normalized


def _created_timestamp() -> str:
    raw_epoch = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if raw_epoch:
        try:
            epoch = int(raw_epoch)
            return _datetime.datetime.fromtimestamp(
                epoch, tz=_datetime.timezone.utc
            ).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (OSError, OverflowError, ValueError):
            pass
    # Fixed placeholder for reproducible builds; override with SOURCE_DATE_EPOCH.
    return "1970-01-01T00:00:00Z"


def _spdx_package(
    record: dict[str, Any], spdx_id: str, purpose: str
) -> dict[str, Any]:
    license_value = _spdx_license(record.get("license"))
    package: dict[str, Any] = {
        "SPDXID": spdx_id,
        "name": record["name"],
        "versionInfo": record["version"],
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "licenseConcluded": license_value,
        "licenseDeclared": license_value,
        "copyrightText": NOASSERTION,
        "supplier": "NOASSERTION",
        "primaryPackagePurpose": purpose,
        "externalRefs": [
            {
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": _purl(record["name"], record["version"]),
            }
        ],
    }
    if record.get("source") == "requirements.lock":
        installed_version = record.get("installed_version")
        if installed_version and installed_version != record["version"]:
            package["comment"] = (
                "Version from requirements.lock; installed metadata version "
                f"{installed_version} differs and was not used for the license "
                "assertion."
            )
        elif not installed_version:
            package["comment"] = (
                "Version from requirements.lock; package not installed."
            )
    elif record.get("locked_version") and record["locked_version"] != record["version"]:
        package["comment"] = (
            "Version from installed metadata; requirements.lock pins "
            f"{record['locked_version']}."
        )
    return package


def build_spdx(
    *,
    requirements: Path | None = DEFAULT_REQUIREMENTS,
) -> dict[str, Any]:
    project = _project_info()
    dependencies = _package_records(requirements)

    project_id = _spdx_id(project["name"], project["version"])
    package_ids = {project_id: project}
    dependency_ids: list[str] = []
    for record in dependencies:
        base = _spdx_id(record["name"], record["version"])
        spdx_id = base
        suffix = 2
        while spdx_id in package_ids:
            spdx_id = f"{base}-{suffix}"
            suffix += 1
        package_ids[spdx_id] = record
        dependency_ids.append(spdx_id)

    packages = [
        _spdx_package(
            {**project, "source": "project", "locked_version": None},
            project_id,
            "APPLICATION",
        )
    ]
    packages.extend(
        _spdx_package(package_ids[spdx_id], spdx_id, "LIBRARY")
        for spdx_id in dependency_ids
    )

    relationships: list[dict[str, str]] = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": project_id,
        }
    ]
    relationships.extend(
        {
            "spdxElementId": project_id,
            "relationshipType": "DEPENDS_ON",
            "relatedSpdxElement": spdx_id,
        }
        for spdx_id in dependency_ids
    )

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{project['name']}-{project['version']}",
        "documentNamespace": (
            f"urn:spdx:wyrmwood:{_canonical_name(project['name'])}:{project['version']}"
        ),
        "creationInfo": {
            "created": _created_timestamp(),
            "creators": [f"Tool: {TOOL_NAME}-{TOOL_VERSION}"],
        },
        "documentDescribes": [project_id],
        "packages": packages,
        "relationships": relationships,
    }


def _cyclonedx_component(
    record: dict[str, Any], component_type: str
) -> dict[str, Any]:
    component: dict[str, Any] = {
        "type": component_type,
        "bom-ref": _purl(record["name"], record["version"]),
        "name": record["name"],
        "version": record["version"],
        "purl": _purl(record["name"], record["version"]),
    }
    license_value = _clean_text(record.get("license"))
    if license_value:
        component["licenses"] = [{"license": {"name": license_value}}]
    if record.get("source") == "requirements.lock":
        properties = [
            {
                "name": "wyrmwood:sbom:source",
                "value": "requirements.lock",
            }
        ]
        if (
            record.get("installed_version")
            and record["installed_version"] != record["version"]
        ):
            properties.append(
                {
                    "name": "wyrmwood:sbom:installed-version",
                    "value": record["installed_version"],
                }
            )
        component["properties"] = properties
    elif record.get("locked_version") and record["locked_version"] != record["version"]:
        component["properties"] = [
            {
                "name": "wyrmwood:sbom:locked-version",
                "value": record["locked_version"],
            }
        ]
    return component


def build_cyclonedx(
    *,
    requirements: Path | None = DEFAULT_REQUIREMENTS,
) -> dict[str, Any]:
    project = _project_info()
    dependencies = _package_records(requirements)

    project_ref = _purl(project["name"], project["version"])
    components = [_cyclonedx_component(record, "library") for record in dependencies]
    dependency_refs = sorted(
        {component["bom-ref"] for component in components}
    )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:"
        + str(
            uuid.uuid5(
                uuid.NAMESPACE_URL,
                f"wyrmwood-sbom:{_canonical_name(project['name'])}:{project['version']}",
            )
        ),
        "version": 1,
        "metadata": {
            "tools": [
                {
                    "vendor": "Wyrmwood",
                    "name": TOOL_NAME,
                    "version": TOOL_VERSION,
                }
            ],
            "component": _cyclonedx_component(project, "application"),
        },
        "components": components,
        "dependencies": [
            {"ref": project_ref, "dependsOn": dependency_refs},
            *[
                {"ref": reference, "dependsOn": []}
                for reference in dependency_refs
            ],
        ],
    }


def build_document(
    fmt: str,
    *,
    requirements: Path | None = DEFAULT_REQUIREMENTS,
) -> dict[str, Any]:
    if fmt == "spdx":
        return build_spdx(requirements=requirements)
    if fmt == "cyclonedx":
        return build_cyclonedx(requirements=requirements)
    raise ValueError(f"unsupported SBOM format: {fmt}")


def _write(document: dict[str, Any], output: Path) -> None:
    text = json.dumps(document, indent=2, sort_keys=True) + "\n"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(text, encoding="utf-8")


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate a deterministic offline Wyrmwood SBOM."
    )
    parser.add_argument(
        "--format",
        choices=("spdx", "cyclonedx"),
        required=True,
        help="SPDX 2.3 JSON or CycloneDX 1.5 JSON.",
    )
    parser.add_argument(
        "--output",
        required=True,
        type=Path,
        help="Write the JSON document to this path (parents are created).",
    )
    parser.add_argument(
        "--requirements",
        type=Path,
        default=DEFAULT_REQUIREMENTS,
        help="Pinned requirements file (default: requirements.lock).",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        document = build_document(args.format, requirements=args.requirements)
    except OSError as exc:
        print(f"sbom: cannot read input: {exc}", file=sys.stderr)
        return 2
    _write(document, args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
