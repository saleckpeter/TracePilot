from __future__ import annotations

import copy
import json
from pathlib import Path
from types import SimpleNamespace

from tracepilot_agent.evaluation import (
    _safe_ratio,
    recompute_alert_only_report,
    run_comparison,
    summarize_runs,
)

ROOT = Path(__file__).resolve().parents[2]
HISTORICAL = ROOT / "evaluations/historical-2026-11-08.json"


def test_summarize_runs_keeps_failures_in_denominator_and_separates_auto_pass() -> None:
    case = SimpleNamespace(ground_truth=SimpleNamespace(verdict="malicious"))
    runs = [
        {
            "alert_id": "A",
            "status": "execution_failed",
            "output": None,
            "tool_calls": [],
            "citation_validation": {},
            "latency_ms": 0,
        },
        {
            "alert_id": "B",
            "status": "needs_review",
            "output": {
                "verdict": "malicious",
                "evidence_ids": ["EV-1"],
                "citation_ids": [],
            },
            "tool_calls": [],
            "citation_validation": {
                "valid_evidence_ids": ["EV-1"],
                "invalid_evidence_ids": [],
                "valid_citation_ids": [],
                "invalid_citation_ids": [],
            },
            "latency_ms": 0,
        },
    ]
    metrics = summarize_runs(runs, {"A": case, "B": case})
    assert metrics["cases"] == 2
    assert metrics["failures"] == 1
    assert metrics["failure_rate"] == 0.5
    assert metrics["verdict_correct_runs"] == 1
    assert metrics["overall_accuracy"] == 0.5
    assert metrics["conditional_accuracy"] == 1.0
    assert metrics["needs_review_runs"] == 1
    assert metrics["automatic_passed_runs"] == 0
    assert metrics["automatic_pass_rate"] == 0.0
    assert metrics["claimed_evidence_runs"] == 1
    assert metrics["with_valid_evidence_runs"] == 1
    assert metrics["with_invalid_evidence_runs"] == 0


def test_recompute_historical_alert_only_report_counts_truthfully() -> None:
    historical = json.loads(HISTORICAL.read_text(encoding="utf-8"))
    untouched = copy.deepcopy(historical)
    report = recompute_alert_only_report(historical)

    assert historical == untouched  # source report is never rewritten in place
    assert report["metadata"]["evaluation_kind"] == "historical_offline_audit_not_new_model_experiment"
    assert report["metadata"]["source_provider"] == "live"
    assert report["metadata"]["source_case_count"] == 12
    assert set(report["systems"]) == {"alert_only"}
    metrics = report["systems"]["alert_only"]["metrics"]
    assert metrics["cases"] == 12
    assert metrics["verdict_correct_runs"] == 10
    assert metrics["overall_accuracy"] == _safe_ratio(10, 12)
    assert metrics["claimed_evidence_runs"] == 12
    assert metrics["with_valid_evidence_runs"] == 0
    assert metrics["with_invalid_evidence_runs"] == 12
    assert metrics["needs_review_runs"] == 12
    assert metrics["failures"] == 0
    assert metrics["failure_rate"] == 0.0
    assert metrics["automatic_pass_rate"] == 0.0
    assert metrics["status_counts"] == {"needs_review": 12}
    runs = report["systems"]["alert_only"]["runs"]
    assert all(run["status"] == "needs_review" for run in runs)
    assert all(run["checks"]["evidence_ids_valid"] is False for run in runs)
    assert all(run["checks"]["citations_valid"] is True for run in runs)
    assert all("alert_only_ids_must_be_empty" in run["checks"]["issues"] for run in runs)
    assert all(run["output"]["verdict"] == run["expected_verdict"] for run in runs if run["alert_id"] == "ALT-PY-004")


def test_no_rag_comparison_uses_only_three_correctly_named_groups() -> None:
    report = run_comparison(provider="offline", limit=2, use_rag=False)
    assert list(report["systems"]) == [
        "deterministic_baseline",
        "alert_only",
        "agent_tools_only",
    ]
    assert report["metadata"]["use_rag"] is False
    assert all(len(group["runs"]) == 2 for group in report["systems"].values())
    assert all(group["runs"][0].get("use_rag") is False for group in report["systems"].values())


def test_default_comparison_still_has_four_groups() -> None:
    report = run_comparison(provider="offline", limit=1, use_rag=True)
    assert set(report["systems"]) == {
        "deterministic_baseline",
        "alert_only",
        "agent_tools_only",
        "agent_rag",
    }
