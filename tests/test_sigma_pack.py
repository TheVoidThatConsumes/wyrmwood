from __future__ import annotations

import importlib.util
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
