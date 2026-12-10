from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
import uuid
from pathlib import Path

import yaml

from wyrm.contracts import (
    SOURCE_DEVICES,
    SOURCE_HEALTH,
    SOURCE_HONEYPOT,
    SOURCE_IDS,
    SOURCE_NIDS,
    SOURCE_NSM,
    SOURCE_VPN,
)

ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "packaging" / "sigma"
LINTER = ROOT / "scripts" / "sigma-lint.py"

SOURCES = {
    SOURCE_IDS,
    SOURCE_NIDS,
    SOURCE_NSM,
    SOURCE_VPN,
    SOURCE_HONEYPOT,
    SOURCE_DEVICES,
    SOURCE_HEALTH,
}
CORRELATION_TYPES = {
    "event_count",
    "value_count",
    "temporal",
    "temporal_ordered",
}
ATOMIC_METADATA = (
    "id",
    "title",
    "status",
    "description",
    "author",
    "date",
    "references",
    "tags",
    "logsource",
    "detection",
    "falsepositives",
    "level",
)


def _documents() -> list[dict]:
    documents: list[dict] = []
    paths = sorted({*PACK.rglob("*.yml"), *PACK.rglob("*.yaml")})
    for path in paths:
        for document in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            if isinstance(document, dict):
                documents.append(document)
    return documents


def _split_documents() -> tuple[list[dict], list[dict]]:
    documents = _documents()
    rules = [document for document in documents if "correlation" not in document]
    correlations = [
        document for document in documents if "correlation" in document
    ]
    return rules, correlations


def _load_linter():
    spec = importlib.util.spec_from_file_location("wyrm_sigma_lint", LINTER)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_pack_lints_clean():
    result = subprocess.run(
        [sys.executable, str(LINTER), str(PACK)],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "12 rules" in result.stdout
    assert "4 correlations" in result.stdout


def test_rule_and_correlation_counts():
    rules, correlations = _split_documents()
    assert len(rules) == 12
    assert len(correlations) == 4


def test_ids_and_titles_are_unique():
    documents = _documents()
    ids = [document["id"] for document in documents]
    titles = [document["title"] for document in documents]
    assert len(ids) == len(set(ids))
    assert len(titles) == len(set(titles))
    assert all(uuid.UUID(value).version == 4 for value in ids)


def test_atomic_rules_have_required_metadata():
    rules, _ = _split_documents()
    assert len(rules) >= 6
    for rule in rules:
        missing = [key for key in ATOMIC_METADATA if key not in rule]
        assert not missing, f"{rule.get('title')!r} missing {missing}"
        assert rule["status"] == "test"
        assert rule["logsource"]["product"] == "wyrm"
        assert len(rule["title"]) <= 256


def test_all_sources_are_known_contract_constants():
    rules, _ = _split_documents()
    services = {rule["logsource"]["service"] for rule in rules}
    assert services <= SOURCES
    assert services == SOURCES


def test_linter_sources_match_contracts():
    linter = _load_linter()
    assert set(linter.ALLOWED_SOURCES) == SOURCES


def test_correlation_references_resolve():
    rules, correlations = _split_documents()
    documents = rules + correlations
    known = {document["id"] for document in documents}
    known.update(
        document["name"] for document in documents if document.get("name")
    )
    for correlation in correlations:
        spec = correlation["correlation"]
        references = spec["rules"]
        assert len(references) >= 2
        missing = [reference for reference in references if reference not in known]
        assert not missing, (
            f"{correlation['title']!r} has unresolved references: {missing}"
        )
        assert spec["group-by"]
        assert spec["timespan"]


def test_correlation_types_cover_sigma_2_1_set():
    _, correlations = _split_documents()
    types = {correlation["correlation"]["type"] for correlation in correlations}
    assert types == CORRELATION_TYPES


REGISTRY = ROOT / "scripts" / "sigma-registry.py"
MANIFEST = PACK / "pack.json"


def test_registry_check_clean():
    result = subprocess.run(
        [sys.executable, str(REGISTRY), "--check", str(PACK)],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "12 rules, 4 correlations" in result.stdout


def test_registry_pins_every_rule_correlation_and_fixture():
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    rules, correlations = _split_documents()
    assert {entry["id"] for entry in manifest["rules"]} == {
        rule["id"] for rule in rules
    }
    assert {entry["id"] for entry in manifest["correlations"]} == {
        correlation["id"] for correlation in correlations
    }
    for entry in [*manifest["rules"], *manifest["correlations"]]:
        path = PACK / entry["file"]
        assert hashlib.sha256(path.read_bytes()).hexdigest() == entry["sha256"]
        assert entry["fixture"] == "fixtures/events.json"
    fixtures = json.loads((PACK / "fixtures" / "events.json").read_text())
    for entry in manifest["rules"]:
        pair = fixtures["fixtures"][entry["id"]]
        assert pair["positive"]["source"] == entry["source"]
        assert pair["negative"]["source"] == entry["source"]
    for entry in manifest["correlations"]:
        pair = fixtures["correlations"][entry["id"]]
        assert len(pair["events"]) >= 2
        assert len(pair["negative_events"]) >= 2


def _field(event: dict, path: str):
    value = event
    for part in path.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


def _seconds(timestamp: str) -> float:
    from datetime import datetime

    return datetime.fromisoformat(timestamp.replace("Z", "+00:00")).timestamp()


def _timespan_seconds(value: str) -> int:
    unit = value[-1]
    return int(value[:-1]) * {"s": 1, "m": 60, "h": 3600}[unit]


def test_correlation_count_fixtures_satisfy_condition():
    _, correlations = _split_documents()
    fixtures = json.loads((PACK / "fixtures" / "events.json").read_text())[
        "correlations"
    ]
    for correlation in correlations:
        spec = correlation["correlation"]
        if spec["type"] not in {"event_count", "value_count"}:
            continue
        events = fixtures[correlation["id"]]["events"]
        window = _timespan_seconds(spec["timespan"])
        groups: dict[tuple, list[dict]] = {}
        for event in events:
            key = tuple(_field(event, path) for path in spec["group-by"])
            groups.setdefault(key, []).append(event)
        satisfied = False
        for group in groups.values():
            ordered = sorted(group, key=lambda event: _seconds(event["timestamp"]))
            for index, start in enumerate(ordered):
                start_at = _seconds(start["timestamp"])
                inside = [
                    event
                    for event in ordered[index:]
                    if _seconds(event["timestamp"]) - start_at <= window
                ]
                if spec["type"] == "event_count":
                    count = len(inside)
                else:
                    count = len(
                        {
                            _field(event, spec["condition"]["field"])
                            for event in inside
                        }
                    )
                if count >= spec["condition"]["gte"]:
                    satisfied = True
        assert satisfied, (
            f"{correlation['name']} fixture cannot satisfy {spec['condition']}"
        )


def test_registry_ownership_and_deprecation_contract():
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    assert manifest["content_owner"] == "wyrmwood"
    assert manifest["evaluation_owner"] == "ocelli"
    assert all(rule["owner"] == "wyrmwood" for rule in manifest["rules"])
    assert all(
        correlation["owner"] == "ocelli"
        for correlation in manifest["correlations"]
    )
    assert "must not re-implement" in manifest["duplicate_policy"]
    assert manifest["deprecated"] == []
    assert manifest["compatibility"]["sigma"] == "2.1"
    assert manifest["compatibility"]["ocelli_event_schema"] == 1
