from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVAL_PATH = ROOT / "research" / "corpus" / "evaluate.py"


def _load_eval():
    spec = importlib.util.spec_from_file_location("wyrm_research_eval", EVAL_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_research_aggregate_per_label():
    ev = _load_eval()
    cases = [
        {
            "id": "a",
            "expected": ["DEAUTH_FLOOD"],
            "actual": ["DEAUTH_FLOOD"],
            "negative": False,
            "ok": True,
        },
        {
            "id": "b",
            "expected": ["DEAUTH_FLOOD"],
            "actual": [],
            "negative": False,
            "ok": False,
        },
        {
            "id": "c",
            "expected": [],
            "actual": ["DEAUTH_FLOOD"],
            "negative": True,
            "ok": False,
        },
    ]
    summary = ev.aggregate(cases)
    assert summary["cases"] == 3
    assert summary["negative_cases"] == 1
    assert summary["negative_fp_cases"] == 1
    assert summary["per_label"]["DEAUTH_FLOOD"] == {
        "tp": 1,
        "fp": 1,
        "fn": 1,
        "precision": 0.5,
        "recall": 0.5,
        "f1": 0.5,
    }
    assert summary["micro"] == {
        "tp": 1,
        "fp": 1,
        "fn": 1,
        "precision": 0.5,
        "recall": 0.5,
        "f1": 0.5,
    }


def test_research_hash_check(tmp_path):
    ev = _load_eval()
    pcap = tmp_path / "case.pcap"
    pcap.write_bytes(b"pcap")
    case = {
        "id": "case",
        "pcap": "case.pcap",
        "sha256": hashlib.sha256(pcap.read_bytes()).hexdigest(),
    }
    ev.check_hash(case, tmp_path)
    case["sha256"] = "0" * 64
    try:
        ev.check_hash(case, tmp_path)
    except SystemExit:
        pass
    else:
        raise AssertionError("hash mismatch was not rejected")
