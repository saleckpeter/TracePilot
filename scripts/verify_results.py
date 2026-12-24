"""Re-run the offline experiments and audit a saved historical report.

Default mode never rewrites the committed snapshot. Machine-dependent timings,
timestamps, generated IDs and float scores from the ranker are excluded.
"""
from __future__ import annotations

import argparse
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "python" / "tracepilot_agent" / "data"
HISTORY = ROOT / "evaluations" / "historical-2026-11-08.json"
SNAPSHOT = ROOT / "evaluations" / "offline.json"
sys.path.insert(0, str(ROOT / "python"))
os.environ.update(
    TRACEPILOT_PROVIDER="offline",
    LANGSMITH_TRACING="false",
    LANGCHAIN_TRACING_V2="false",
)

from tracepilot_agent.evaluation import recompute_alert_only_report, run_comparison
from tracepilot_agent.retrieval_evaluation import run_retrieval_benchmark


def summarize(group: dict, truth: dict[str, str]) -> dict:
    rows = []
    for run in group["runs"]:
        output = run.get("output") or {}
        expected = truth[run["alert_id"]]
        if run["expected_verdict"] != expected:
            raise ValueError(f"Label mismatch in {run['alert_id']}")
        rows.append({
            "alert_id": run["alert_id"],
            "expected": expected,
            "predicted": output.get("verdict"),
            "status": run["status"],
            "evidence_ids": output.get("evidence_ids", []),
            "citation_ids": output.get("citation_ids", []),
        })
    if Counter(r["alert_id"] for r in rows) != Counter(truth.keys()):
        raise ValueError("Each labelled case must be scored exactly once")
    correct = sum(r["expected"] == r["predicted"] for r in rows)
    metrics = group["metrics"]
    if correct != metrics["verdict_correct_runs"] or len(rows) != metrics["cases"]:
        raise ValueError("Summary is inconsistent with per-case decisions")
    result = {
        "metrics": {k: v for k, v in metrics.items() if k != "average_latency_ms"},
        "runs": rows,
    }
    if "pair_metrics" in group:
        result["pair_metrics"] = group["pair_metrics"]
    return result


def read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def reproduce() -> dict:
    legacy = read(DATA / "benchmark.json")
    labels = read(DATA / "contrastive_pairs" / "labels.json")
    truth = {
        "legacy": {c["alert"]["id"]: c["ground_truth"]["verdict"] for c in legacy["cases"]},
        "contrastive": {
            alert_id: pair["expected_verdicts"][side]
            for pair in labels["pairs"]
            for side, alert_id in pair["alert_ids"].items()
        },
    }
    inputs = [*DATA.rglob("*.json"), *(DATA.parent / "knowledge").glob("*.md"), HISTORY]
    result = {
        "input_sha256": {
            p.relative_to(ROOT).as_posix(): sha256(p.read_bytes()).hexdigest()
            for p in sorted(inputs, key=lambda f: f.as_posix())
        },
        "provider": "offline",
        "contrastive_label_status": labels["label_status"],
    }
    for dataset, expected in truth.items():
        report = run_comparison(provider="offline", dataset=dataset, full=True)
        result[dataset] = {}
        for name, group in report["systems"].items():
            item = summarize(group, expected)
            result[dataset][name] = item
            print(dataset, name, item["metrics"]["verdict_correct_runs"], "/", len(expected))

    modes = run_retrieval_benchmark(top_k=3)["modes"]
    for name, mode in modes.items():
        # The full failure list duplicates query rows with non-portable raw scores.
        mode["failures"] = {
            category: [row["id"] for row in rows]
            for category, rows in mode["failures"].items()
        }
        for row in mode["query_results"]:
            row["returned"] = [hit["chunk_id"] for hit in row["returned"]]
        m = mode["metrics"]
        print(name, "hits", m["hit_at_3_hits"], "MRR", m["mrr"],
              "false recalls", m["out_of_domain_false_recalls"])
    result["retrieval_top_3"] = modes

    archive = read(HISTORY)
    archived = {}
    for name, group in archive["systems"].items():
        runs = group["runs"]
        if Counter(r["alert_id"] for r in runs) != Counter(truth["legacy"].keys()):
            raise ValueError(f"Incomplete historical group {name}")
        if any(r["expected_verdict"] != truth["legacy"][r["alert_id"]] for r in runs):
            raise ValueError(f"Historical label mismatch in {name}")
        count = sum((r.get("output") or {}).get("verdict") == truth["legacy"][r["alert_id"]]
                    for r in runs)
        if round(count / len(runs), 4) != group["metrics"]["overall_accuracy"]:
            raise ValueError(f"Historical accuracy mismatch in {name}")
        archived[name] = {"correct": count, "total": len(runs)}
    result["historical_verdict_counts"] = archived
    audit = recompute_alert_only_report(archive)["systems"]["alert_only"]
    result["historical_alert_only_rechecked"] = summarize(audit, truth["legacy"])
    print("archived alert_only, needs_review", audit["metrics"]["needs_review_runs"])
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Replace the tracked offline snapshot")
    args = parser.parse_args()
    result = reproduce()
    if args.write:
        SNAPSHOT.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n",
                            encoding="utf-8", newline="\n")
        print("Wrote", SNAPSHOT.name)
    else:
        saved = read(SNAPSHOT)
        changes = sorted(k for k in result.keys() | saved.keys() if result.get(k) != saved.get(k))
        if changes:
            print("Snapshot differs in", ", ".join(changes), file=sys.stderr)
            return 1
        print("Offline snapshot matches.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
