#!/usr/bin/env python3
"""Evaluate the R1 Tier-1 corpus with the real Wyrmwood detector.

Verifies every pcap hash, runs process_pcap_full, and reports per-detection
precision/recall/F1 plus negative-case false positives. Corpus test vectors (detection quality gate).

Usage:
  python3 tests/corpus/evaluate.py --split test \
      --json /tmp/tier1-test.json \
      --markdown /tmp/tier1-test.md
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for _package in ("wyrmtap", "wyrm-common", "wyrm-ids", "wyrm-vpn", "wyrm-pot"):
    sys.path.insert(0, str(ROOT / "packages" / _package / "src"))

from wyrm.config import DetectionConfig
from wyrm_ids.detector import process_pcap_full

DEFAULT_MANIFEST = ROOT / "tests" / "corpus" / "tier1" / "manifest.json"


def load_manifest(path: Path) -> dict:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if payload.get("schema") != 1:
        raise SystemExit(f"unsupported corpus schema: {payload.get('schema')!r}")
    return payload


def check_hash(case: dict, corpus_root: Path) -> None:
    pcap = corpus_root / case["pcap"]
    expected = case.get("sha256")
    if not pcap.is_file():
        raise SystemExit(f"missing pcap: {pcap}")
    actual = hashlib.sha256(pcap.read_bytes()).hexdigest()
    if expected and actual != expected:
        raise SystemExit(f"pcap hash mismatch for {case['id']}: {actual} != {expected}")


def evaluate_case(case: dict, corpus_root: Path) -> dict:
    check_hash(case, corpus_root)
    cfg = DetectionConfig(**case.get("config", {}))
    result = process_pcap_full(
        str(corpus_root / case["pcap"]),
        cfg,
        default_channel=6,
        known_devices=case.get("known_devices"),
    )
    actual = sorted({alert.type for alert in result["alerts"]})
    expected = sorted(case.get("expected", []))
    expected_set, actual_set = set(expected), set(actual)
    return {
        "id": case["id"],
        "split": case.get("split", "test"),
        "negative": bool(case.get("negative")),
        "expected": expected,
        "actual": actual,
        "true_positives": sorted(expected_set & actual_set),
        "false_positives": sorted(actual_set - expected_set),
        "false_negatives": sorted(expected_set - actual_set),
        "ok": expected_set <= actual_set,
    }


def aggregate(cases: list[dict]) -> dict:
    labels = sorted(
        {label for case in cases for label in case["expected"] + case["actual"]}
    )
    per_label = {}
    total_tp = total_fp = total_fn = 0
    for label in labels:
        tp = sum(
            1
            for case in cases
            if label in case["expected"] and label in case["actual"]
        )
        fp = sum(
            1
            for case in cases
            if label not in case["expected"] and label in case["actual"]
        )
        fn = sum(
            1
            for case in cases
            if label in case["expected"] and label not in case["actual"]
        )
        total_tp += tp
        total_fp += fp
        total_fn += fn
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = (
            2 * precision * recall / (precision + recall)
            if precision + recall
            else 0.0
        )
        per_label[label] = {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
        }

    positive = [case for case in cases if not case["negative"]]
    negative = [case for case in cases if case["negative"]]
    tp = total_tp
    fp = total_fp
    fn = total_fn
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "cases": len(cases),
        "positive_cases": len(positive),
        "negative_cases": len(negative),
        "case_recall": round(
            sum(1 for case in cases if case["ok"]) / len(cases), 4
        )
        if cases
        else 0.0,
        "negative_fp_cases": sum(1 for case in negative if case["actual"]),
        "micro": {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
        },
        "per_label": per_label,
    }


def markdown(payload: dict) -> str:
    summary = payload["summary"]
    lines = [
        f"# Tier-1 corpus scorecard — {payload['split']}",
        "",
        f"- Cases: **{summary['cases']}** "
        f"({summary['positive_cases']} positive, {summary['negative_cases']} negative)",
        f"- Case recall: **{summary['case_recall']:.4f}**",
        f"- Negative cases with alerts: **{summary['negative_fp_cases']}**",
        f"- Micro precision/recall/F1: "
        f"**{summary['micro']['precision']:.4f} / "
        f"{summary['micro']['recall']:.4f} / "
        f"{summary['micro']['f1']:.4f}**",
        "",
        "| Label | TP | FP | FN | Precision | Recall | F1 |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for label, m in summary["per_label"].items():
        lines.append(
            f"| `{label}` | {m['tp']} | {m['fp']} | {m['fn']} | "
            f"{m['precision']:.2f} | {m['recall']:.2f} | {m['f1']:.2f} |"
        )
    lines += ["", "## Cases", "", "| Case | Expected | Actual | Result |", "|---|---|---|---|"]
    for case in payload["cases"]:
        lines.append(
            f"| `{case['id']}` | {', '.join(case['expected']) or '—'} | "
            f"{', '.join(case['actual']) or '—'} | "
            f"{'PASS' if case['ok'] else 'FAIL'} |"
        )
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    parser.add_argument("--split", choices=("train", "test", "all"), default="test")
    parser.add_argument("--tier", choices=("1", "2", "3", "all"), default="all")
    parser.add_argument("--json", default=None)
    parser.add_argument("--markdown", default=None)
    parser.add_argument(
        "--fail-on-failures",
        action="store_true",
        help="exit nonzero if any case misses its expected set or a negative case alerts",
    )
    args = parser.parse_args()

    manifest_path = Path(args.manifest)
    payload = load_manifest(manifest_path)
    corpus_root = manifest_path.parent
    selected = [
        case
        for case in payload["cases"]
        if (args.split == "all" or case.get("split", "test") == args.split)
        and (args.tier == "all" or int(case.get("tier", 1)) == int(args.tier))
    ]
    results = [evaluate_case(case, corpus_root) for case in selected]
    report = {
        "schema": 1,
        "suite": payload.get("suite", "tier1"),
        "split": args.split,
        "tier": args.tier,
        "summary": aggregate(results),
        "cases": results,
    }
    text = json.dumps(report, indent=2) + "\n"
    if args.json:
        target = Path(args.json)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        print(f"scorecard: {target}")
    else:
        print(text)
    if args.markdown:
        target = Path(args.markdown)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(markdown(report), encoding="utf-8")
        print(f"markdown: {target}")
    summary = report["summary"]
    print(
        f"{args.split}: {summary['cases']} cases, "
        f"case_recall={summary['case_recall']:.4f}, "
        f"micro_f1={summary['micro']['f1']:.4f}, "
        f"negative_fp_cases={summary['negative_fp_cases']}"
    )
    if args.fail_on_failures:
        bad = [
            case
            for case in results
            if not case["ok"] or (case["negative"] and case["actual"])
        ]
        if bad:
            print(
                "regressions: " + ", ".join(case["id"] for case in bad),
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
