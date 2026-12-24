from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from langchain_core.messages import AIMessage

from tracepilot_agent.agent import InvestigationAgent
from tracepilot_agent.contrastive import (
    CONTRASTIVE_CASES_PATH,
    CONTRASTIVE_LABELS_PATH,
    ContrastiveValidationError,
    evaluate_pair_metrics,
    labels_by_alert,
    load_contrastive_labels,
    validate_contrastive_dataset,
)
from tracepilot_agent.evaluation import comparison_markdown, run_comparison
from tracepilot_agent.models import OfflineTriageChatModel
from tracepilot_agent.rag import SecurityKnowledgeBase
from tracepilot_agent.repository import CaseRepository
from tracepilot_agent.tools import build_tools

ROOT = Path(__file__).resolve().parents[2]


def test_contrastive_dataset_validator_reports_required_shape() -> None:
    summary = validate_contrastive_dataset()
    assert summary["ok"] is True
    assert summary["case_count"] == 24
    assert summary["pair_count"] == 12
    assert summary["domain_counts"] == {"data": 4, "endpoint": 4, "identity": 4}
    assert summary["causal_pairs"] == 8
    assert summary["irrelevant_pairs"] == 4
    assert summary["expected_verdict_counts"] == {
        "benign": 9,
        "malicious": 5,
        "suspicious": 10,
    }
    assert summary["review_status"] == "draft_unreviewed"


def test_cases_are_unlabelled_and_pairs_only_change_declared_fact() -> None:
    cases_document = json.loads(CONTRASTIVE_CASES_PATH.read_text(encoding="utf-8"))
    labels = load_contrastive_labels()
    raw_cases = {case["alert"]["id"]: case for case in cases_document["cases"]}
    for raw_case in raw_cases.values():
        assert "ground_truth" not in raw_case
        assert raw_case["asset"]["signals"] == []
        for event in raw_case["events"]:
            assert "signals" not in event["details"]
    for pair in labels["pairs"]:
        base = raw_cases[pair["alert_ids"]["base"]]
        changed = raw_cases[pair["alert_ids"]["changed"]]
        base_alert = copy.deepcopy(base["alert"])
        changed_alert = copy.deepcopy(changed["alert"])
        base_alert.pop("id")
        changed_alert.pop("id")
        assert base_alert == changed_alert
        assert pair["review_status"] == "draft_unreviewed"
        assert pair["label_reason"]
        assert pair["playbook_refs"]
        assert set(pair["key_evidence_ids"]) == {"base", "changed"}
        allowed = pair["allowed_changes"]
        assert len(base["events"]) == len(changed["events"])
        for index, (b_event, c_event) in enumerate(
            zip(base["events"], changed["events"], strict=True)
        ):
            if index == allowed["event_index"]:
                assert b_event["message"] != c_event["message"]
                assert b_event["raw"] != c_event["raw"]
                assert set(allowed["detail_fields"]) == {
                    key
                    for key in set(b_event["details"]) | set(c_event["details"])
                    if b_event["details"].get(key) != c_event["details"].get(key)
                }
            else:
                b_without_id = {k: v for k, v in b_event.items() if k != "id"}
                c_without_id = {k: v for k, v in c_event.items() if k != "id"}
                assert b_without_id == c_without_id


def test_validator_rejects_label_leak_and_mismatched_change(tmp_path: Path) -> None:
    cases_doc = json.loads(CONTRASTIVE_CASES_PATH.read_text(encoding="utf-8"))
    labels_doc = json.loads(CONTRASTIVE_LABELS_PATH.read_text(encoding="utf-8"))
    cases_doc["cases"][0]["ground_truth"] = {"verdict": "benign", "reason": "leak"}
    cases_path = tmp_path / "cases.json"
    labels_path = tmp_path / "labels.json"
    cases_path.write_text(json.dumps(cases_doc, ensure_ascii=False), encoding="utf-8")
    labels_path.write_text(json.dumps(labels_doc, ensure_ascii=False), encoding="utf-8")
    with pytest.raises(ContrastiveValidationError, match="labels leaked"):
        validate_contrastive_dataset(
            cases_path=cases_path, labels_path=labels_path, manifest_path=None
        )


def test_generator_is_deterministic_with_fixed_seed(tmp_path: Path) -> None:
    script = ROOT / "scripts" / "build_contrastive_pairs.py"
    outputs = []
    for name in ("first", "second"):
        destination = tmp_path / name
        completed = subprocess.run(
            [sys.executable, str(script), "--output-dir", str(destination)],
            cwd=str(ROOT),
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        assert completed.returncode == 0, completed.stderr
        outputs.append(
            (
                (destination / "cases.json").read_bytes(),
                (destination / "labels.json").read_bytes(),
                (destination / "manifest.json").read_bytes(),
            )
        )
    assert outputs[0] == outputs[1]
    assert outputs[0][0] == CONTRASTIVE_CASES_PATH.read_bytes()
    assert outputs[0][1] == CONTRASTIVE_LABELS_PATH.read_bytes()
    first_order = [c["alert"]["id"] for c in json.loads(outputs[0][0])["cases"]]
    assert first_order == [c["alert"]["id"] for c in json.loads(outputs[0][0])["cases"]]


def test_actual_tool_payloads_contain_changed_fact_but_no_labels(monkeypatch) -> None:
    repo = CaseRepository(CONTRASTIVE_CASES_PATH, require_labels=False)
    repo.load()
    kb = SecurityKnowledgeBase()
    kb.load()
    tools = {tool.name: tool for tool in build_tools(repo, kb, include_rag=False)}
    labels = load_contrastive_labels()

    captured_alerts = {}

    def capture_invoke(self, messages):
        human = next(message for message in messages if message.content and "ALERT_JSON:" in str(message.content))
        text = str(human.content)
        captured_alerts[text] = True
        return AIMessage(content=json.dumps({
            "verdict": "suspicious", "confidence": 0.5, "risk_score": 30,
            "summary": "captured", "evidence_ids": [], "citation_ids": [],
            "recommended_actions": [], "telemetry_gaps": [],
        }, ensure_ascii=False))

    monkeypatch.setattr(OfflineTriageChatModel, "invoke", capture_invoke)
    agent = InvestigationAgent(repository=repo, knowledge_base=kb)
    for pair in labels["pairs"]:
        payloads = {}
        for side in ("base", "changed"):
            alert_id = pair["alert_ids"][side]
            telemetry = json.loads(tools["search_telemetry"].invoke({"alert_id": alert_id}))
            context = json.loads(tools["get_entity_context"].invoke({"alert_id": alert_id}))
            payloads[side] = (telemetry, context)
            assert telemetry["event_signals"] == []
            assert "ground_truth" not in json.dumps(telemetry, ensure_ascii=False)
            assert "ground_truth" not in json.dumps(context, ensure_ascii=False)
            assert "label_reason" not in json.dumps(context, ensure_ascii=False)
            agent.run_alert_only(alert_id, provider="offline")
        base_alert = payloads["base"][0]["alert"].copy()
        changed_alert = payloads["changed"][0]["alert"].copy()
        base_alert.pop("id")
        changed_alert.pop("id")
        assert base_alert == changed_alert
        allowed = pair["allowed_changes"]
        b_event = payloads["base"][0]["events"][allowed["event_index"]]
        c_event = payloads["changed"][0]["events"][allowed["event_index"]]
        assert b_event["message"] != c_event["message"]
        assert b_event["raw"] != c_event["raw"]
        assert set(allowed["detail_fields"]) == {
            key
            for key in set(b_event["details"]) | set(c_event["details"])
            if b_event["details"].get(key) != c_event["details"].get(key)
        }
    assert len(captured_alerts) == 24


def _runs_from_expected(labels: dict, *, override=None) -> list[dict]:
    override = override or {}
    runs = []
    for pair in labels["pairs"]:
        for side in ("base", "changed"):
            alert_id = pair["alert_ids"][side]
            verdict = pair["expected_verdicts"][side]
            status = "ok"
            if alert_id in override:
                patch = override[alert_id]
                verdict = patch.get("verdict", verdict)
                status = patch.get("status", status)
            output = None if status in {"execution_failed", "validation_failed"} else {
                "verdict": verdict,
                "evidence_ids": [],
                "citation_ids": [],
                "summary": "synthetic",
                "confidence": 0.5,
                "risk_score": 30,
                "recommended_actions": [],
                "telemetry_gaps": [],
            }
            runs.append({"alert_id": alert_id, "status": status, "output": output, "error": "timeout" if status == "execution_failed" else None})
    return runs


def test_pair_metrics_definitions_false_release_and_failure_denominators() -> None:
    labels = load_contrastive_labels()
    perfect = evaluate_pair_metrics(_runs_from_expected(labels), labels)
    assert perfect["pairs_evaluated"] == 12
    assert perfect["both_correct_rate"] == 1.0
    assert perfect["change_direction_accuracy"] == 1.0
    assert perfect["irrelevant_consistency_rate"] == 1.0
    assert perfect["false_release_count"] == 0
    assert perfect["needs_review_runs"] == 0
    assert perfect["failed_runs"] == 0

    changed_non_benign = next(
        pair for pair in labels["pairs"]
        if pair["expected_change"] and pair["expected_verdicts"]["changed"] != "benign"
    )
    other_non_benign = next(
        pair for pair in labels["pairs"]
        if pair["expected_change"] and pair is not changed_non_benign and pair["expected_verdicts"]["base"] != "benign"
    )
    review_pair = next(
        pair for pair in labels["pairs"]
        if pair["expected_change"]
        and pair["pair_id"] not in {changed_non_benign["pair_id"], other_non_benign["pair_id"]}
    )
    override = {
        changed_non_benign["alert_ids"]["changed"]: {"verdict": "benign", "status": "ok"},
        other_non_benign["alert_ids"]["base"]: {"status": "execution_failed"},
    }
    runs = _runs_from_expected(labels, override=override)
    # A correct verdict that still needs review remains correct for judgement but never auto-releases.
    review_id = review_pair["alert_ids"]["changed"]
    for run in runs:
        if run["alert_id"] == review_id:
            run["status"] = "needs_review"
    metrics = evaluate_pair_metrics(runs, labels)
    assert metrics["pairs_evaluated"] == 12  # failures never leave the denominator
    assert metrics["failed_runs"] == 1
    assert metrics["false_benign_predictions"] == 1
    assert metrics["false_release_count"] == 1
    assert metrics["needs_review_runs"] == 1
    assert metrics["change_direction_correct_pairs"] == 6
    assert metrics["change_direction_accuracy"] == round(6 / 8, 4)
    assert metrics["both_correct_pairs"] == 10
    assert metrics["both_correct_rate"] == round(10 / 12, 4)
    assert any(item["failure_reasons"] for item in metrics["pair_results"])
    assert any("expected" in diff for item in metrics["pair_results"] for diff in item["differences"])


def test_full_contrastive_comparison_uses_same_24_inputs_for_four_groups() -> None:
    report = run_comparison(provider="offline", dataset="contrastive", full=True)
    meta = report["metadata"]
    assert meta["dataset"] == "contrastive"
    assert meta["case_count"] == 24 and meta["selection_is_full"] is True
    assert meta["label_status"] == "draft_unreviewed"
    assert meta["metrics_are_draft"] is True
    assert set(report["systems"]) == {
        "deterministic_baseline", "alert_only", "agent_tools_only", "agent_rag"
    }
    id_orders = [
        [run["alert_id"] for run in payload["runs"]]
        for payload in report["systems"].values()
    ]
    assert all(len(order) == 24 for order in id_orders)
    assert all(order == id_orders[0] for order in id_orders)
    for name, payload in report["systems"].items():
        assert payload["metrics"]["cases"] == 24
        pm = payload["pair_metrics"]
        assert pm["pairs_evaluated"] == 12
        assert pm["incomplete_selection_pairs"] == pm["unselected_pairs"] == 0
        assert pm["runs_evaluated"] == 24
        assert pm["failure_rate"] == payload["metrics"]["failure_rate"]
        assert set(pm["denominators"]) == {
            "both_correct_rate", "change_direction_accuracy",
            "irrelevant_consistency_rate", "false_release_count",
        }


def test_contrastive_requires_explicit_full_or_limit() -> None:
    with pytest.raises(ValueError, match="requires full=True"):
        run_comparison(provider="offline", dataset="contrastive")
    partial = run_comparison(provider="offline", dataset="contrastive", limit=6, use_rag=False)
    assert partial["metadata"]["case_count"] == 6
    assert partial["metadata"]["selection_is_full"] is False
    # The first six entries of this fixed shuffle have no matching partners.
    for payload in partial["systems"].values():
        metrics = payload["pair_metrics"]
        assert metrics["pairs_evaluated"] == 0
        assert metrics["incomplete_selection_pairs"] == 6
        assert metrics["unselected_pairs"] == 6
        assert metrics["runs_evaluated"] == 6
        assert metrics["pair_results"] == []
        assert metrics["failed_runs"] == 0
        assert metrics["failure_rate"] == payload["metrics"]["failure_rate"] == 0
    markdown = comparison_markdown(partial)
    assert "Single-member pairs" in markdown
    assert "0/0" not in markdown
    with pytest.raises(ValueError, match="either full=True or an explicit limit"):
        run_comparison(provider="offline", dataset="contrastive", limit=6, full=True)


def test_partial_pair_metrics_count_selected_failures_and_unpaired_runs() -> None:
    labels = load_contrastive_labels()
    first, second = labels["pairs"][:2]
    failed_id = first["alert_ids"]["changed"]
    single_id = second["alert_ids"]["base"]
    runs = _runs_from_expected(labels, override={
        failed_id: {"status": "execution_failed"},
        single_id: {"verdict": "benign"},
    })[:3]
    metrics = evaluate_pair_metrics(runs, labels)
    assert metrics["pairs_evaluated"] == metrics["expected_change_pairs"] == 1
    assert metrics["incomplete_selection_pairs"] == 1
    assert metrics["unselected_pairs"] == 10
    assert metrics["runs_evaluated"] == 3
    assert metrics["failed_runs"] == 1
    assert metrics["failure_rate"] == round(1 / 3, 4)
    assert metrics["false_release_count"] == 1
    assert metrics["pair_results"][0]["failure_reasons"][0]["alert_id"] == failed_id
    assert metrics["pair_results"][0]["false_release_count"] == 0
    # A selected member missing its run still counts as a failure.
    missing = evaluate_pair_metrics(
        runs[:1], labels, selected_alert_ids=set(first["alert_ids"].values())
    )
    assert missing["pairs_evaluated"] == 1
    assert missing["failed_runs"] == 1
    assert missing["failure_rate"] == 0.5
    assert missing["pair_results"][0]["changed"]["status"] == "missing_run"


def test_cli_contrastive_requires_explicit_scope_and_emits_consistent_names(tmp_path: Path) -> None:
    env = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONPATH": str(ROOT / "python")}
    missing_scope = subprocess.run(
        [sys.executable, "-m", "tracepilot_agent.cli", "evaluate", "--provider", "offline", "--dataset", "contrastive", "--output-dir", str(tmp_path)],
        cwd=str(ROOT), env=env, capture_output=True, text=True, encoding="utf-8", check=False,
    )
    assert missing_scope.returncode == 2
    assert "requires --full" in missing_scope.stderr
    assert not list(tmp_path.glob("evaluation_contrastive_*.json"))

    completed = subprocess.run(
        [sys.executable, "-m", "tracepilot_agent.cli", "evaluate", "--provider", "offline", "--dataset", "contrastive", "--full", "--no-rag", "--output-dir", str(tmp_path)],
        cwd=str(ROOT), env=env, capture_output=True, text=True, encoding="utf-8", check=False,
    )
    assert completed.returncode == 0, completed.stderr
    json_path = next(tmp_path.glob("evaluation_contrastive_*.json"))
    md_path = next(tmp_path.glob("evaluation_contrastive_*.md"))
    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert report["metadata"]["case_count"] == 24
    assert report["metadata"]["selection_is_full"] is True
    assert list(report["systems"]) == [
        "deterministic_baseline", "alert_only", "agent_tools_only"
    ]
    markdown = md_path.read_text(encoding="utf-8")
    for key in report["systems"]:
        assert key in completed.stdout and key in json_path.read_text(encoding="utf-8")
    for label in ("Deterministic baseline", "Alert-only", "Tools, no RAG"):
        assert label in markdown
    assert "Tools + cited RAG" not in markdown
    assert "DRAFT" in markdown and "draft_unreviewed" in markdown
    assert "Contrastive pair metrics" in markdown
