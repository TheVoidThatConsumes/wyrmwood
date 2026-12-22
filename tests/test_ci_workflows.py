"""Supply-chain invariants for the GitHub Actions workflows."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"


def _workflow_files() -> list[Path]:
    return sorted(WORKFLOWS.glob("*.yml"))


def test_every_action_is_pinned_to_a_commit_sha():
    pattern = re.compile(r"uses:\s*([^\s#]+)")
    for path in _workflow_files():
        refs = pattern.findall(path.read_text(encoding="utf-8"))
        assert refs, path.name
        for ref in refs:
            assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", ref), (
                path.name,
                ref,
            )


def test_self_hosted_jobs_do_not_run_fork_pull_requests():
    guard = "github.event.pull_request.head.repo.full_name == github.repository"
    for path in _workflow_files():
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        # PyYAML (YAML 1.1) reads the bare key `on` as boolean True.
        triggers = document.get("on") or document.get(True) or {}
        if "pull_request" not in triggers:
            continue
        for name, job in (document.get("jobs") or {}).items():
            runs_on = job.get("runs-on")
            if not isinstance(runs_on, list) or "self-hosted" not in runs_on:
                continue
            condition = str(job.get("if") or "")
            assert guard in condition, (path.name, name)
