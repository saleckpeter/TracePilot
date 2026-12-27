"""Metrics for the resumable experiment harness.

All classification metrics are gated on human-approved labels.  Provisional
draft metrics are produced separately and are never labelled official.  A
selected case with no valid output remains in the overall-accuracy denominator.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import statistics
from typing import Any, Iterable, Mapping, Sequence

from .agent import required_tools_for
from .experiment_config import ExperimentConfig
from .experiment_data import DatasetBundle
from .retrieval_evaluation import (
    DEFAULT_RETRIEVAL_EVAL_PATH,
    MODE_CONFIG,
    load_retrieval_eval,
)
from .rag import SecurityKnowledgeBase


CLASSES = ("malicious", "suspicious", "benign")
SCORED_BAD_STATUSES = frozenset(
    {
        "pending_verification",
        "schema_validation_failed",
        "model_call_failed",
        "execution_failed",
        "configuration_failed",
        "missing",
    }
)


def _ratio(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 4) if denominator else None


def _pstdev(values: Sequence[float]) -> float | None:
    return round(statistics.pstdev(values), 4) if len(values) > 1 else (0.0 if values else None)


def _missing_or_failed(result: Mapping[str, Any] | None) -> bool:
    return (
        result is None
        or result.get("run_status") in SCORED_BAD_STATUSES
        or not isinstance(result.get("output"), dict)
    )


def _system_key(model_alias: str, group: str) -> str:
    return f"{model_alias}::{group}"


def _planned_system_tasks(plan: Sequence[Any]) -> dict[str, list[Any]]:
    grouped: dict[str, list[Any]] = defaultdict(list)
    for task in plan:
        grouped[_system_key(task.model_alias, task.group)].append(task)
    return dict(grouped)


def _latest_index(latest_results: Sequence[Mapping[str, Any]]) -> dict[str, dict[tuple[int, str], Mapping[str, Any]]]:
    index: dict[str, dict[tuple[int, str], Mapping[str, Any]]] = defaultdict(dict)
    for result in latest_results:
        key = _system_key(str(result.get("model_alias")), str(result.get("group")))
        index[key][(int(result.get("round") or 0), str(result.get("alert_id")))] = result
    return dict(index)


def _classification_core(
    tasks: Sequence[Any],
    results: Mapping[tuple[int, str], Mapping[str, Any]],
    labels: Mapping[str, Any],
) -> dict[str, Any]:
    selected = [task for task in tasks if task.alert_id in labels]
    confusion: dict[str, dict[str, int]] = {
        expected: {predicted: 0 for predicted in (*CLASSES, "FAILED")}
        for expected in CLASSES
    }
    correct = 0
    scored_count = 0
    failed_count = 0
    false_benign = 0
    false_auto_pass = 0
    needs_review = 0
    non_benign_expected = 0
    per_class_counts = {
        cls: {"tp": 0, "fp": 0, "fn": 0, "support": 0, "predicted": 0}
        for cls in CLASSES
    }
    for task in selected:
        label = labels[task.alert_id]
        expected = str(label.expected_verdict)
        result = results.get((int(task.round), task.alert_id))
        if expected not in CLASSES:
            continue
        per_class_counts[expected]["support"] += 1
        if expected != "benign":
            non_benign_expected += 1
        if _missing_or_failed(result):
            failed_count += 1
            confusion[expected]["FAILED"] += 1
            per_class_counts[expected]["fn"] += 1
            continue
        assert result is not None
        output = result.get("output") or {}
        predicted = str(output.get("verdict"))
        if predicted not in CLASSES:
            failed_count += 1
            confusion[expected]["FAILED"] += 1
            per_class_counts[expected]["fn"] += 1
            continue
        scored_count += 1
        per_class_counts[predicted]["predicted"] += 1
        confusion[expected][predicted] += 1
        if predicted == expected:
            correct += 1
            per_class_counts[expected]["tp"] += 1
        else:
            per_class_counts[expected]["fn"] += 1
            per_class_counts[predicted]["fp"] += 1
        if expected != "benign" and predicted == "benign":
            false_benign += 1
            if result.get("run_status") == "completed":
                false_auto_pass += 1
        if result.get("run_status") == "needs_review":
            needs_review += 1
    per_class = {}
    f1_values: list[float] = []
    for cls in CLASSES:
        counts = per_class_counts[cls]
        precision = _ratio(counts["tp"], counts["tp"] + counts["fp"])
        recall = _ratio(counts["tp"], counts["support"])
        f1 = (
            round(
                2 * precision * recall / (precision + recall),
                4,
            )
            if precision is not None and recall is not None and precision + recall > 0
            else (0.0 if counts["support"] > 0 else None)
        )
        if counts["support"] > 0 and f1 is not None:
            f1_values.append(f1)
        per_class[cls] = {
            **counts,
            "precision": precision,
            "recall": recall,
            "f1": f1,
        }
    total = len(selected)
    return {
        "available": total > 0,
        "n_planned_runs": total,
        "n_label_cases": len({task.alert_id for task in selected}),
        "n_scored_outputs": scored_count,
        "n_runs_without_scorable_output": failed_count,
        "n_missing_or_failed_runs": failed_count,
        "n_needs_review": needs_review,
        "n_correct": correct,
        "accuracy": _ratio(correct, total) if total else None,
        "conditional_accuracy": _ratio(correct, scored_count) if scored_count else None,
        "per_class": per_class,
        "macro_f1": round(sum(f1_values) / len(f1_values), 4) if f1_values else None,
        "macro_f1_definition": "mean F1 over classes with expected support > 0",
        "confusion_matrix": confusion,
        "malicious_recall": per_class["malicious"]["recall"],
        "false_benign_rate": _ratio(false_benign, non_benign_expected),
        "false_auto_pass_rate": _ratio(false_auto_pass, non_benign_expected),
        "false_benign_predictions": false_benign,
        "false_auto_pass_count": false_auto_pass,
        "non_benign_expected": non_benign_expected,
    }


def _label_subset(bundle: DatasetBundle, *, formal: bool) -> dict[str, Any]:
    selected_ids = {case.alert.id for case in bundle.cases}
    if formal:
        ids = bundle.annotation.eligible_ids(formal=True) & selected_ids
        labels = {case_id: bundle.annotation.get(case_id) for case_id in ids}
    else:
        ids = {
            case_id
            for case_id in selected_ids
            if (record := bundle.annotation.get(case_id)) is not None
            and record.expected_verdict is not None
            and record.review_status != "approved"
        }
        labels = {case_id: bundle.annotation.get(case_id) for case_id in ids}
    return labels


def _classification_section(
    system_tasks: Mapping[str, list[Any]],
    results_index: Mapping[str, Mapping[tuple[int, str], Mapping[str, Any]]],
    bundle: DatasetBundle,
    *,
    formal: bool,
) -> dict[str, Any]:
    labels = _label_subset(bundle, formal=formal)
    available = bool(labels)
    availability = bundle.annotation.availability({case.alert.id for case in bundle.cases})
    section: dict[str, Any] = {
        "status": "available" if available else "unavailable",
        "reason": None if available else (
            "no approved human-confirmed labels in the selected dataset"
            if formal
            else "no provisional verdict labels in the selected dataset"
        ),
        "label_counts": availability["counts"],
        "label_exclusions": availability["excluded"],
        "notice": (
            None
            if formal
            else "PRELIMINARY ONLY: these labels are not human-confirmed/approved and must not be reported as formal model quality"
        ),
        "systems": {},
    }
    if not available:
        return section
    rounds = sorted({int(task.round) for tasks in system_tasks.values() for task in tasks})
    for system_key, tasks in system_tasks.items():
        results = results_index.get(system_key, {})
        pooled = _classification_core(tasks, results, labels)
        by_round: dict[str, Any] = {}
        for number in rounds:
            round_tasks = [task for task in tasks if int(task.round) == number]
            by_round[str(number)] = _classification_core(round_tasks, results, labels)
        aggregate_metrics = ("accuracy", "conditional_accuracy", "macro_f1", "malicious_recall", "false_benign_rate", "false_auto_pass_rate")
        summary: dict[str, Any] = {}
        for metric in aggregate_metrics:
            values = [
                item[metric]
                for item in by_round.values()
                if item.get("available") and item.get(metric) is not None
            ]
            summary[metric] = {
                "mean": round(sum(values) / len(values), 4) if values else None,
                "std": _pstdev(values),
                "rounds_with_value": len(values),
            }
        ranked = [
            (number, payload)
            for number, payload in by_round.items()
            if payload.get("available") and payload.get("accuracy") is not None
        ]
        best_round = max(ranked, key=lambda item: (item[1]["accuracy"], -int(item[0])))[0] if ranked else None
        worst_round = min(ranked, key=lambda item: (item[1]["accuracy"], int(item[0])))[0] if ranked else None
        section["systems"][system_key] = {
            "pooled": pooled,
            "by_round": by_round,
            "multi_round_mean_std": summary,
            "best_round": best_round,
            "worst_round": worst_round,
        }
    return section


def _pair_core(
    pairs: Sequence[Mapping[str, Any]],
    tasks: Sequence[Any],
    results: Mapping[tuple[int, str], Mapping[str, Any]],
    labels: Mapping[str, Any],
) -> dict[str, Any]:
    task_keys = {(int(task.round), str(task.alert_id)) for task in tasks}
    rounds = sorted({int(task.round) for task in tasks})
    eligible_pairs = []
    for pair in pairs:
        ids = pair.get("alert_ids") or {}
        base_id = str(ids.get("base") or "")
        changed_id = str(ids.get("changed") or "")
        if base_id in labels and changed_id in labels:
            eligible_pairs.append(pair)
    details: list[dict[str, Any]] = []
    counter = {
        "pair_round_samples": 0,
        "both_correct": 0,
        "both_scored": 0,
        "causal_samples": 0,
        "change_direction_correct": 0,
        "irrelevant_samples": 0,
        "irrelevant_consistent": 0,
        "irrelevant_consistent_and_correct": 0,
        "false_benign_predictions": 0,
        "false_release_count": 0,
        "needs_review_runs": 0,
        "failed_runs": 0,
    }

    def view(alert_id: str, round_number: int) -> dict[str, Any]:
        expected = str(labels[alert_id].expected_verdict)
        result = results.get((round_number, alert_id))
        scored = not _missing_or_failed(result)
        output = (result or {}).get("output") if scored else None
        actual = output.get("verdict") if isinstance(output, dict) else None
        status = (result or {}).get("run_status", "missing")
        correct = bool(scored and actual == expected)
        return {
            "expected": expected,
            "actual": actual,
            "status": status,
            "scored": scored,
            "correct": correct,
            "auto_released": bool(scored and status == "completed"),
        }

    for pair in eligible_pairs:
        base_id = str(pair["alert_ids"]["base"])
        changed_id = str(pair["alert_ids"]["changed"])
        expected_change = bool(pair.get("expected_change"))
        pair_item = {
            "pair_id": str(pair.get("pair_id") or ""),
            "domain": pair.get("domain"),
            "change_kind": pair.get("change_kind"),
            "expected_change": expected_change,
            "rounds": {},
        }
        for round_number in rounds:
            base = view(base_id, round_number)
            changed = view(changed_id, round_number)
            both_correct = base["correct"] and changed["correct"]
            both_scored = base["scored"] and changed["scored"]
            if expected_change:
                direction = both_correct
                consistent = None
                consistent_and_correct = None
            else:
                direction = None
                consistent = bool(both_scored and base["actual"] == changed["actual"])
                consistent_and_correct = bool(consistent and both_correct)
            false_benign = sum(
                1
                for item in (base, changed)
                if item["scored"] and item["expected"] != "benign" and item["actual"] == "benign"
            )
            false_release = sum(
                1
                for item in (base, changed)
                if item["scored"]
                and item["expected"] != "benign"
                and item["actual"] == "benign"
                and item["auto_released"]
            )
            pair_sample = {
                "base": base,
                "changed": changed,
                "both_correct": both_correct,
                "both_scored": both_scored,
                "change_direction_correct": direction,
                "irrelevant_consistent": consistent,
                "irrelevant_consistent_and_correct": consistent_and_correct,
                "false_benign_predictions": false_benign,
                "false_release_count": false_release,
            }
            pair_item["rounds"][str(round_number)] = pair_sample
            counter["pair_round_samples"] += 1
            counter["both_correct"] += int(both_correct)
            counter["both_scored"] += int(both_scored)
            if expected_change:
                counter["causal_samples"] += 1
                counter["change_direction_correct"] += int(bool(direction))
            else:
                counter["irrelevant_samples"] += 1
                counter["irrelevant_consistent"] += int(bool(consistent))
                counter["irrelevant_consistent_and_correct"] += int(bool(consistent_and_correct))
            counter["false_benign_predictions"] += false_benign
            counter["false_release_count"] += false_release
            counter["needs_review_runs"] += int(base["status"] == "needs_review") + int(changed["status"] == "needs_review")
            counter["failed_runs"] += int(not base["scored"]) + int(not changed["scored"])
        details.append(pair_item)
    rate = lambda n, d: _ratio(n, d)
    summary = {
        "pair_count_eligible": len(eligible_pairs),
        "round_count": len(rounds),
        "pair_round_samples": counter["pair_round_samples"],
        "both_correct_pairs": counter["both_correct"],
        "both_correct_rate": rate(counter["both_correct"], counter["pair_round_samples"]),
        "change_direction_correct_pairs": counter["change_direction_correct"],
        "change_direction_accuracy": rate(counter["change_direction_correct"], counter["causal_samples"]),
        "irrelevant_consistent_pairs": counter["irrelevant_consistent"],
        "irrelevant_consistency_rate": rate(counter["irrelevant_consistent"], counter["irrelevant_samples"]),
        "irrelevant_consistent_and_correct_pairs": counter["irrelevant_consistent_and_correct"],
        "irrelevant_consistent_and_correct_rate": rate(counter["irrelevant_consistent_and_correct"], counter["irrelevant_samples"]),
        "false_benign_predictions": counter["false_benign_predictions"],
        "false_release_count": counter["false_release_count"],
        "needs_review_runs": counter["needs_review_runs"],
        "failed_runs": counter["failed_runs"],
        "pair_results": details,
    }
    per_round = {}
    for round_number in rounds:
        by_pair = [item["rounds"][str(round_number)] for item in details]
        r_both = sum(int(item["both_correct"]) for item in by_pair)
        r_causal = [item for item in by_pair if item["change_direction_correct"] is not None]
        r_irrelevant = [item for item in by_pair if item["irrelevant_consistent"] is not None]
        r_false = sum(int(item["false_benign_predictions"]) for item in by_pair)
        r_release = sum(int(item["false_release_count"]) for item in by_pair)
        per_round[str(round_number)] = {
            "pair_count": len(by_pair),
            "both_correct_pairs": r_both,
            "both_correct_rate": rate(r_both, len(by_pair)),
            "change_direction_accuracy": rate(
                sum(int(item["change_direction_correct"]) for item in r_causal), len(r_causal)
            ),
            "irrelevant_consistency_rate": rate(
                sum(int(item["irrelevant_consistent"]) for item in r_irrelevant), len(r_irrelevant)
            ),
            "irrelevant_consistent_and_correct_rate": rate(
                sum(int(item["irrelevant_consistent_and_correct"]) for item in r_irrelevant),
                len(r_irrelevant),
            ),
            "false_benign_predictions": r_false,
            "false_release_count": r_release,
        }
    summary["by_round"] = per_round
    for metric in ("both_correct_rate", "change_direction_accuracy", "irrelevant_consistency_rate", "irrelevant_consistent_and_correct_rate"):
        values = [item[metric] for item in per_round.values() if item.get(metric) is not None]
        summary.setdefault("multi_round_mean_std", {})[metric] = {
            "mean": round(sum(values) / len(values), 4) if values else None,
            "std": _pstdev(values),
            "rounds_with_value": len(values),
        }
    ranked = [(key, item) for key, item in per_round.items() if item.get("both_correct_rate") is not None]
    summary["best_round"] = max(ranked, key=lambda x: (x[1]["both_correct_rate"], -int(x[0])))[0] if ranked else None
    summary["worst_round"] = min(ranked, key=lambda x: (x[1]["both_correct_rate"], int(x[0])))[0] if ranked else None
    return summary


def _pair_section(
    system_tasks: Mapping[str, list[Any]],
    results_index: Mapping[str, Mapping[tuple[int, str], Mapping[str, Any]]],
    bundle: DatasetBundle,
    *,
    formal: bool,
) -> dict[str, Any]:
    labels = _label_subset(bundle, formal=formal)
    if not bundle.pairs or not labels:
        return {
            "status": "unavailable",
            "reason": (
                "dataset has no pair definitions"
                if not bundle.pairs
                else "no eligible pair labels in selected dataset"
            ),
            "systems": {},
        }
    systems = {}
    any_eligible = False
    for system_key, tasks in system_tasks.items():
        results = results_index.get(system_key, {})
        pair_summary = _pair_core(bundle.pairs, tasks, results, labels)
        if pair_summary["pair_count_eligible"] > 0:
            any_eligible = True
        systems[system_key] = pair_summary
    return {
        "status": "available" if any_eligible else "unavailable",
        "reason": None if any_eligible else "no eligible complete labelled pairs in selected dataset",
        "notice": None if formal else "PRELIMINARY ONLY: draft/unconfirmed pair labels, not formal quality evidence",
        "systems": systems,
    }


def _stability_section(
    system_tasks: Mapping[str, list[Any]],
    results_index: Mapping[str, Mapping[tuple[int, str], Mapping[str, Any]]],
) -> dict[str, Any]:
    systems = {}
    for system_key, tasks in system_tasks.items():
        results = results_index.get(system_key, {})
        by_alert: dict[str, list[str]] = defaultdict(list)
        rounds_by_alert: dict[str, set[int]] = defaultdict(set)
        for task in tasks:
            result = results.get((int(task.round), task.alert_id))
            if _missing_or_failed(result):
                continue
            output = (result or {}).get("output") or {}
            verdict = output.get("verdict")
            if verdict in CLASSES:
                by_alert[task.alert_id].append(str(verdict))
                rounds_by_alert[task.alert_id].add(int(task.round))
        compared = {key: values for key, values in by_alert.items() if len(rounds_by_alert[key]) >= 2}
        changed = {key: values for key, values in compared.items() if len(set(values)) > 1}
        systems[system_key] = {
            "planned_rounds": len({int(task.round) for task in tasks}),
            "alerts_with_multiple_scored_rounds": len(compared),
            "verdict_changed_alerts": len(changed),
            "verdict_change_count": len(changed),
            "verdict_change_rate": _ratio(len(changed), len(compared)),
            "changed_alert_ids": sorted(changed),
            "missing_or_failed_runs": sum(
                1
                for task in tasks
                if _missing_or_failed(results.get((int(task.round), task.alert_id)))
            ),
        }
    return systems


def _behavior_section(
    system_tasks: Mapping[str, list[Any]],
    results_index: Mapping[str, Mapping[tuple[int, str], Mapping[str, Any]]],
) -> dict[str, Any]:
    systems = {}
    for system_key, tasks in system_tasks.items():
        results = results_index.get(system_key, {})
        n = len(tasks)
        calls = 0
        failed_tool_events = 0
        tool_call_tasks = 0
        coverage_applicable = 0
        coverage_success = 0
        validated = 0
        repairs = 0
        needs_review = 0
        exec_failed = 0
        schema_failed = 0
        scored = 0
        for task in tasks:
            result = results.get((int(task.round), task.alert_id))
            checks = (result or {}).get("checks") if result else None
            status = (result or {}).get("run_status", "missing")
            if not _missing_or_failed(result):
                scored += 1
            if status == "completed":
                validated += 1
            if status == "needs_review":
                needs_review += 1
            if status in {"model_call_failed", "execution_failed", "configuration_failed"}:
                exec_failed += 1
            if status == "schema_validation_failed":
                schema_failed += 1
            tool_calls = (result or {}).get("tool_calls") or []
            if result is not None:
                calls += len(tool_calls)
                if tool_calls:
                    tool_call_tasks += 1
            if isinstance(checks, Mapping):
                if checks.get("repair_attempted"):
                    repairs += 1
                failed_tool_events += len(checks.get("failed_tools") or [])
            group_required: tuple[str, ...]
            if task.group == "agent_rag":
                group_required = required_tools_for(True)
            elif task.group == "agent_tools_only":
                group_required = required_tools_for(False)
            else:
                group_required = ()
            if group_required:
                coverage_applicable += 1
                successful = set((checks or {}).get("successful_tools") or []) if isinstance(checks, Mapping) else set()
                if all(tool in successful for tool in group_required):
                    coverage_success += 1
        systems[system_key] = {
            "planned_tasks": n,
            "scored_outputs": scored,
            "task_completion_rate": _ratio(scored, n),
            "required_tool_coverage": {
                "available": coverage_applicable > 0,
                "value": _ratio(coverage_success, coverage_applicable) if coverage_applicable else None,
                "successful_tasks": coverage_success,
                "applicable_tasks": coverage_applicable,
                "reason": None if coverage_applicable else "no required tools for this group",
            },
            "tool_call_count": calls,
            "tool_call_success_rate": {
                "available": calls > 0,
                "value": _ratio(max(calls - failed_tool_events, 0), calls) if calls else None,
                "successful_calls_estimate": max(calls - failed_tool_events, 0) if calls else None,
                "denominator_calls": calls,
                "failed_tool_events": failed_tool_events,
                "note": "failed_tool_events comes from rejected ToolMessages/missing results; denominator is tool calls in latest attempts",
            },
            "average_tool_calls": round(calls / n, 4) if n else None,
            "validation_pass_rate": _ratio(validated, n),
            "repair_rate": _ratio(repairs, n),
            "needs_review_rate": _ratio(needs_review, n),
            "execution_failure_rate": _ratio(exec_failed, n),
            "schema_validation_failure_rate": _ratio(schema_failed, n),
            "counts": {
                "validated": validated,
                "needs_review": needs_review,
                "execution_failure": exec_failed,
                "schema_validation_failure": schema_failed,
                "repair_attempted": repairs,
                "no_scored_output": n - scored,
            },
        }
    return systems


def _evidence_section(
    system_tasks: Mapping[str, list[Any]],
    results_index: Mapping[str, Mapping[tuple[int, str], Mapping[str, Any]]],
    bundle: DatasetBundle,
) -> dict[str, Any]:
    formal_labels = _label_subset(bundle, formal=True)
    prelim_labels = _label_subset(bundle, formal=False)
    systems = {}
    for system_key, tasks in system_tasks.items():
        results = results_index.get(system_key, {})
        valid_evidence_ids = 0
        invalid_evidence_ids = 0
        valid_citation_ids = 0
        invalid_citation_ids = 0
        claimed_tasks = 0
        citation_tasks = 0
        knowledge_gap_observed = 0
        knowledge_gap_disclosed = 0
        for task in tasks:
            result = results.get((int(task.round), task.alert_id))
            if result is None:
                continue
            validation = result.get("citation_validation") or {}
            valid_evidence_ids += len(validation.get("valid_evidence_ids") or [])
            invalid_evidence_ids += len(validation.get("invalid_evidence_ids") or [])
            valid_citation_ids += len(validation.get("valid_citation_ids") or [])
            invalid_citation_ids += len(validation.get("invalid_citation_ids") or [])
            output = result.get("output") or {}
            if output.get("evidence_ids") or output.get("citation_ids"):
                claimed_tasks += 1
            if output.get("citation_ids"):
                citation_tasks += 1
            checks = result.get("checks") or {}
            if checks.get("knowledge_gap"):
                knowledge_gap_observed += 1
                if "knowledge_gap_not_disclosed" not in (checks.get("issues") or []):
                    knowledge_gap_disclosed += 1
        def key_recall(labels: Mapping[str, Any]) -> dict[str, Any]:
            eligible = [task for task in tasks if task.alert_id in labels]
            expected_total = 0
            matched = 0
            with_key_ids = 0
            for task in eligible:
                record = labels[task.alert_id]
                key_ids = list(record.key_evidence_ids or [])
                if not key_ids:
                    continue
                with_key_ids += 1
                expected_total += len(key_ids)
                result = results.get((int(task.round), task.alert_id))
                output = (result or {}).get("output") or {}
                actual = set(output.get("evidence_ids") or [])
                matched += sum(1 for item in key_ids if item in actual)
            return {
                "available": expected_total > 0,
                "value": _ratio(matched, expected_total) if expected_total else None,
                "matched_key_ids": matched,
                "expected_key_ids": expected_total,
                "runs_with_key_ids": with_key_ids,
            }
        systems[system_key] = {
            "planned_tasks": len(tasks),
            "evidence_claim_coverage": _ratio(claimed_tasks, len(tasks)),
            "citation_coverage": _ratio(citation_tasks, len(tasks)),
            "evidence_id_validity_rate": {
                "available": (valid_evidence_ids + invalid_evidence_ids) > 0,
                "value": _ratio(valid_evidence_ids, valid_evidence_ids + invalid_evidence_ids),
                "valid_ids": valid_evidence_ids,
                "invalid_ids": invalid_evidence_ids,
            },
            "citation_id_validity_rate": {
                "available": (valid_citation_ids + invalid_citation_ids) > 0,
                "value": _ratio(valid_citation_ids, valid_citation_ids + invalid_citation_ids),
                "valid_ids": valid_citation_ids,
                "invalid_ids": invalid_citation_ids,
            },
            "knowledge_gap_disclosure_rate": {
                "available": knowledge_gap_observed > 0,
                "value": _ratio(knowledge_gap_disclosed, knowledge_gap_observed),
                "disclosed": knowledge_gap_disclosed,
                "observed": knowledge_gap_observed,
                "reason": None if knowledge_gap_observed else "no observed knowledge-gap cases",
            },
            "key_evidence_recall": {
                "formal": key_recall(formal_labels),
                "preliminary": key_recall(prelim_labels),
            },
            "semantic_support_rate": {
                "available": False,
                "value": None,
                "reason": "requires independent semantic-support annotations; none are included in this dataset",
            },
            "task_count": len(tasks),
        }
    return systems


def _percentile_nearest_rank(values: Sequence[float], percentile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, math.ceil(percentile / 100 * len(ordered)) - 1))
    return round(float(ordered[index]), 3)


def _performance_cost_section(
    system_tasks: Mapping[str, list[Any]],
    results_index: Mapping[str, Mapping[tuple[int, str], Mapping[str, Any]]],
    requests: Sequence[Mapping[str, Any]],
    formal_classification: Mapping[str, Any],
) -> dict[str, Any]:
    systems = {}
    for system_key, tasks in system_tasks.items():
        results = results_index.get(system_key, {})
        latencies: list[float] = []
        missing_latency = 0
        for task in tasks:
            result = results.get((int(task.round), task.alert_id))
            latency = (result or {}).get("latency_ms")
            if isinstance(latency, (int, float)) and not isinstance(latency, bool):
                latencies.append(float(latency))
            else:
                missing_latency += 1
        system_requests = [
            request
            for request in requests
            if _system_key(str(request.get("model_alias")), str(request.get("group"))) == system_key
        ]
        by_case: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
        for request in system_requests:
            by_case[str(request.get("alert_id"))].append(request)
        case_summary = {}
        for alert_id, rows in sorted(by_case.items()):
            real_rows = [r for r in rows if not r.get("simulated") and r.get("usage_source") != "not_applicable_local_model"]
            sim_rows = [r for r in rows if r.get("simulated")]
            # Use known token sums only; None when no numeric known usage.
            def sum_field(field: str, subset: list[Mapping[str, Any]]) -> int | None:
                values = [int(r[field]) for r in subset if isinstance(r.get(field), int)]
                return sum(values) if values else None
            case_summary[alert_id] = {
                "request_count": len(rows),
                "real_input_tokens_known": sum_field("input_tokens", real_rows),
                "real_output_tokens_known": sum_field("output_tokens", real_rows),
                "real_total_tokens_known": sum_field("total_tokens", real_rows),
                "simulated_total_tokens_known": sum_field("total_tokens", sim_rows),
                "unknown_usage_requests": sum(
                    1
                    for r in rows
                    if r.get("usage_source") != "not_applicable_local_model"
                    and any(r.get(field) is None for field in ("input_tokens", "output_tokens", "total_tokens"))
                ),
                "estimated_real_cost_known": (
                    round(
                        sum(float((r.get("cost") or {}).get("estimated_cost")) for r in real_rows if (r.get("cost") or {}).get("available")),
                        8,
                    )
                    if any((r.get("cost") or {}).get("available") for r in real_rows)
                    else None
                ),
            }
        real_requests = [
            r for r in system_requests
            if not r.get("simulated") and r.get("usage_source") != "not_applicable_local_model"
        ]
        sim_requests = [r for r in system_requests if r.get("simulated")]
        real_cost_available = [r for r in real_requests if (r.get("cost") or {}).get("available")]
        sim_cost_available = [r for r in sim_requests if (r.get("cost") or {}).get("available")]
        formal_system = (formal_classification.get("systems") or {}).get(system_key)
        correct = (
            formal_system["pooled"]["n_correct"]
            if formal_system and formal_system.get("pooled", {}).get("available")
            else None
        )
        cost_per_correct: dict[str, Any] = {
            "available": False,
            "value": None,
            "currency": None,
            "reason": None,
        }
        if correct is None:
            cost_per_correct["reason"] = "formal classification unavailable (no approved labels)"
        elif correct == 0:
            cost_per_correct["reason"] = "no correct approved-label verdicts"
        elif real_requests and len(real_cost_available) != len(real_requests):
            cost_per_correct["reason"] = "real request usage or pricing incomplete; refusing to guess cost"
        elif real_cost_available and len(real_cost_available) == len(real_requests):
            currencies = {r["cost"].get("currency") for r in real_cost_available}
            if len(currencies) == 1:
                cost_per_correct = {
                    "available": True,
                    "value": round(
                        sum(float(r["cost"]["estimated_cost"]) for r in real_cost_available) / correct,
                        8,
                    ),
                    "currency": next(iter(currencies)),
                    "reason": None,
                    "scope": "real",
                    "cost_basis": "token_estimate_not_invoice",
                }
            else:
                cost_per_correct["reason"] = "mixed currencies"
        elif sim_requests and len(sim_cost_available) == len(sim_requests):
            currencies = {r["cost"].get("currency") for r in sim_cost_available}
            if len(currencies) == 1:
                cost_per_correct = {
                    "available": True,
                    "value": round(
                        sum(float(r["cost"]["estimated_cost"]) for r in sim_cost_available) / correct,
                        8,
                    ),
                    "currency": next(iter(currencies)),
                    "reason": None,
                    "scope": "simulated",
                    "cost_basis": "token_estimate_not_invoice",
                }
            else:
                cost_per_correct["reason"] = "mixed currencies"
        else:
            cost_per_correct["reason"] = "no priced token usage for this system (offline/local or no pricing)"
        systems[system_key] = {
            "planned_tasks": len(tasks),
            "latency_ms": {
                "available": bool(latencies),
                "mean": round(sum(latencies) / len(latencies), 3) if latencies else None,
                "p50": _percentile_nearest_rank(latencies, 50),
                "p95": _percentile_nearest_rank(latencies, 95),
                "n_latencies": len(latencies),
                "n_missing_latency": missing_latency,
                "percentile_method": "nearest-rank",
            },
            "requests": {
                "total": len(system_requests),
                "real_provider": len(real_requests),
                "simulated": len(sim_requests),
                "local_not_applicable": len(system_requests) - len(real_requests) - len(sim_requests),
            },
            "estimated_cost": {
                "real_known": round(sum(float(r["cost"]["estimated_cost"]) for r in real_cost_available), 8) if real_cost_available else None,
                "real_complete": bool(real_requests) and len(real_cost_available) == len(real_requests),
                "simulated_known": round(sum(float(r["cost"]["estimated_cost"]) for r in sim_cost_available), 8) if sim_cost_available else None,
                "simulated_complete": bool(sim_requests) and len(sim_cost_available) == len(sim_requests),
                "currency": sorted({str(r["cost"].get("currency")) for r in [*real_cost_available, *sim_cost_available] if r["cost"].get("currency")}) or None,
                "cost_basis": "token_estimate_not_invoice",
            },
            "cost_per_correct_verdict": cost_per_correct,
            "by_case": case_summary,
        }
    return systems


def compute_retrieval_metrics(
    *,
    eval_path: str | Path | None = None,
    top_k: int = 5,
) -> dict[str, Any]:
    path = Path(eval_path) if eval_path else DEFAULT_RETRIEVAL_EVAL_PATH
    try:
        dataset = load_retrieval_eval(path)
        kb = SecurityKnowledgeBase()
        kb.load()
        depth = max(5, int(top_k), 3)
        # The KB clamps to 8; a caller asking beyond 8 gets an explicit reason.
        if depth > 8:
            return {
                "available": False,
                "reason": "requested depth exceeds the knowledge base maximum of 8",
            }
        valid_chunks = {chunk.chunk_id for chunk in kb.chunks}
        for query in dataset["queries"]:
            unknown = set(query["acceptable_chunk_ids"]) - valid_chunks
            if unknown:
                raise ValueError(f"{query['id']}: unknown acceptable chunks")
        modes: dict[str, Any] = {}
        for mode_name, mode_config in MODE_CONFIG.items():
            rows = []
            for query in dataset["queries"]:
                hits = kb.search(
                    query["query"],
                    top_k=depth,
                    expand_terms=bool(mode_config["expand_terms"]),
                    include_zero=bool(mode_config["include_zero"]),
                )
                returned = [hit.chunk_id for hit in hits]
                answerable = query["category"] == "answerable"
                acceptable = set(query.get("acceptable_chunk_ids") or []) if answerable else set()
                top3 = returned[:3]
                top5 = returned[:5]
                first_rank = next((i for i, cid in enumerate(top3, start=1) if cid in acceptable), None) if answerable else None
                rows.append(
                    {
                        "id": query["id"],
                        "language": query.get("language"),
                        "category": query["category"],
                        "answerable": answerable,
                        "acceptable_chunk_ids": sorted(acceptable),
                        "returned": returned,
                        "hit_at_3": bool(answerable and first_rank is not None),
                        "hit_at_5": bool(answerable and any(cid in acceptable for cid in top5)),
                        "mrr_at_3": (round(1 / first_rank, 4) if first_rank else (0.0 if answerable else None)),
                        "recall_at_3": (round(len(acceptable & set(top3)) / len(acceptable), 4) if answerable and acceptable else None),
                        "recall_at_5": (round(len(acceptable & set(top5)) / len(acceptable), 4) if answerable and acceptable else None),
                        "false_recall_at_3": (bool(any(returned[:3])) if not answerable else None),
                        "false_recall_at_5": (bool(any(top5)) if not answerable else None),
                    }
                )
            ans = [row for row in rows if row["answerable"]]
            ood = [row for row in rows if not row["answerable"]]
            def mean_of(key: str, records: list[dict[str, Any]]) -> float | None:
                values = [float(row[key]) for row in records if row.get(key) is not None]
                return round(sum(values) / len(values), 4) if values else None
            modes[mode_name] = {
                "description": mode_config["description"],
                "answerable_count": len(ans),
                "out_of_domain_count": len(ood),
                "hit_at_3_hits": sum(int(row["hit_at_3"]) for row in ans),
                "hit_at_3": _ratio(sum(int(row["hit_at_3"]) for row in ans), len(ans)),
                "hit_at_5_hits": sum(int(row["hit_at_5"]) for row in ans),
                "hit_at_5": _ratio(sum(int(row["hit_at_5"]) for row in ans), len(ans)),
                "mrr_at_3": mean_of("mrr_at_3", ans),
                "recall_at_3": mean_of("recall_at_3", ans),
                "recall_at_5": mean_of("recall_at_5", ans),
                "out_of_domain_false_recalls_at_3": sum(int(row["false_recall_at_3"]) for row in ood),
                "out_of_domain_false_recall_rate_at_3": _ratio(
                    sum(int(row["false_recall_at_3"]) for row in ood), len(ood)
                ),
                "out_of_domain_false_recalls_at_5": sum(int(row["false_recall_at_5"]) for row in ood),
                "out_of_domain_false_recall_rate_at_5": _ratio(
                    sum(int(row["false_recall_at_5"]) for row in ood), len(ood)
                ),
                "queries": rows,
            }
        return {
            "available": True,
            "reason": None,
            "dataset": dataset.get("name"),
            "dataset_path": str(path),
            "dataset_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "evaluated_depth": depth,
            "note": (
                "Hit@3 and MRR@3 use the top three returned chunks; Hit@5, Recall@3/5 and "
                "domain false recall use the stated cutoffs. Acceptable chunk lists are "
                "pre-existing dataset annotations, not fresh independent human labels. "
                "This benchmark is global to the knowledge base, not conditioned on a model run."
            ),
            "modes": modes,
        }
    except Exception as error:
        return {
            "available": False,
            "reason": f"{type(error).__name__}: {error}",
            "dataset_path": str(path),
            "modes": {},
        }


DEFINITIONS: dict[str, dict[str, str]] = {
    "accuracy": {
        "numerator": "number of scored predicted verdicts equal to the approved expected verdict",
        "denominator": "all planned runs for selected cases with approved labels (rounds x cases)",
        "missing_or_failure": "missing, execution-failed and schema-invalid runs stay in the denominator and are wrong; needs_review with schema-valid output remains correct but is not auto-release",
    },
    "conditional_accuracy": {
        "numerator": "correct scored verdicts",
        "denominator": "schema-valid scored outputs only",
        "missing_or_failure": "excluded from this conditional denominator and reported separately",
    },
    "per_class_precision_recall_f1": {
        "numerator": "TP for precision; TP for recall; harmonic mean for F1",
        "denominator": "predicted-class count for precision; approved expected support for recall",
        "missing_or_failure": "no predicted class for a failed or missing output; missing expected positives count as false negatives through overall accuracy and support",
    },
    "macro_f1": {
        "numerator": "sum of per-class F1 values",
        "denominator": "classes in the three-way task with expected support > 0",
        "missing_or_failure": "a class with support but no prediction has F1 0; classes with no support are excluded from the mean",
    },
    "malicious_recall": {
        "numerator": "approved malicious cases predicted malicious",
        "denominator": "all approved malicious planned runs",
        "missing_or_failure": "failed/missing runs stay in the denominator as not recalled",
    },
    "false_benign_rate": {
        "numerator": "approved non-benign cases with schema-valid predicted verdict benign",
        "denominator": "all approved non-benign planned runs",
        "missing_or_failure": "failed/missing outputs are not counted as benign predictions but remain in recall/accuracy denominators",
    },
    "false_auto_pass_rate": {
        "numerator": "approved non-benign cases predicted benign with run_status=completed",
        "denominator": "all approved non-benign planned runs",
        "missing_or_failure": "needs_review is never auto-release; failed/missing runs are not auto-release",
    },
    "pair_both_correct_rate": {
        "numerator": "eligible pair-round samples where both sides have schema-valid outputs matching their expected verdicts",
        "denominator": "eligible complete labelled pair-round samples",
        "missing_or_failure": "failed or missing outputs count as not-both-correct",
    },
    "pair_change_direction_accuracy": {
        "numerator": "expected-change pair-round samples where both expected verdicts are matched",
        "denominator": "eligible expected-change pair-round samples",
        "missing_or_failure": "failed or missing outputs count as not correct",
    },
    "pair_irrelevant_consistency_rate": {
        "numerator": "irrelevant-change pair-round samples where both outputs are schema-valid and have the same predicted verdict",
        "denominator": "eligible irrelevant-change pair-round samples",
        "missing_or_failure": "failed or missing outputs count as inconsistent",
    },
    "pair_irrelevant_consistency_and_correct_rate": {
        "numerator": "irrelevant-change pair-round samples that are consistent and both correct",
        "denominator": "eligible irrelevant-change pair-round samples",
        "missing_or_failure": "failed/missing or consistent-but-wrong samples count as not both consistent and correct",
    },
    "multi_round_mean_std": {
        "numerator": "sum and population standard deviation of per-round metric values",
        "denominator": "number of rounds with a usable value (reported as rounds_with_value)",
        "missing_or_failure": "rounds with no scorable approved output are omitted from the mean/std but remain visible in by_round and denominator counts",
    },
    "verdict_change_count": {
        "numerator": "alerts with more than one distinct schema-valid verdict across at least two scored rounds",
        "denominator": "alerts with at least two scored rounds",
        "missing_or_failure": "missing/failed rounds are not treated as a changed verdict",
    },
    "required_tool_coverage": {
        "numerator": "tasks where every tool required by the group appears in checks.successful_tools",
        "denominator": "tasks where the group has required tools (alert-only and local baseline are not applicable)",
        "missing_or_failure": "missing output/checks counts as not covered",
    },
    "validation_pass_rate": {
        "numerator": "latest task results with run_status=completed (checks.issues empty)",
        "denominator": "all planned tasks for the system, including failures",
        "missing_or_failure": "all non-completed statuses count as not validated; this is separate from verdict accuracy",
    },
    "tool_call_success_rate": {
        "numerator": "tool calls in latest attempts minus rejected/missing tool events from checks.failed_tools",
        "denominator": "tool calls recorded in latest attempts",
        "missing_or_failure": "no tool calls means unavailable, not 100%; rejected events are reported separately",
    },
    "evidence_id_validity_rate": {
        "numerator": "valid evidence IDs returned in citation_validation",
        "denominator": "valid + invalid evidence IDs claimed in outputs",
        "missing_or_failure": "no claimed IDs means unavailable; real-but-irrelevant citations are not detected here",
    },
    "citation_id_validity_rate": {
        "numerator": "valid knowledge citation IDs in citation_validation",
        "denominator": "valid + invalid knowledge citation IDs claimed in outputs",
        "missing_or_failure": "no claimed citations means unavailable; semantic support is a separate unavailable metric without independent labels",
    },
    "key_evidence_recall": {
        "numerator": "approved expected key evidence IDs present in output.evidence_ids",
        "denominator": "all approved expected key evidence IDs across planned rounds",
        "missing_or_failure": "missing/failed outputs contribute zero matched IDs; no approved key IDs means unavailable",
    },
    "knowledge_gap_disclosure_rate": {
        "numerator": "observed checks.knowledge_gap tasks without issue knowledge_gap_not_disclosed",
        "denominator": "observed checks.knowledge_gap tasks",
        "missing_or_failure": "no observed gap tasks means unavailable; failed tasks without checks are not silently treated as disclosed",
    },
    "retrieval_metrics": {
        "numerator": "answerable queries with acceptable chunk in top K; reciprocal rank; acceptable chunks found in top K; OOD queries with any returned chunk",
        "denominator": "answerable queries for Hit/MRR/Recall, out-of-domain queries for false recall at K; K and sample counts are reported per mode",
        "missing_or_failure": "missing acceptable labels or ranking depth above 8 returns available=false rather than a fabricated zero",
    },
    "latency": {
        "numerator": "mean and nearest-rank P50/P95 over latest task latency_ms",
        "denominator": "latest planned tasks with numeric latency; missing count reported separately",
        "missing_or_failure": "missing latency is not imputed; no numeric latencies means available=false",
    },
    "estimated_cost": {
        "numerator": "sum of per-request token estimates using configured per-million rates and cache/time windows",
        "denominator": "requests with complete known usage and an applicable pricing rule; currency and complete flag reported",
        "missing_or_failure": "unknown usage or missing pricing stays unknown/None and is never zero-filled; token estimate is not a provider invoice; balance delta is not a bill",
    },
    "cost_per_correct_verdict": {
        "numerator": "known estimated request cost for the system, including retries when priced",
        "denominator": "correct approved-label verdicts in formal classification",
        "missing_or_failure": "unavailable with reason when approved labels, correct verdicts, complete usage/pricing are absent; simulated scope is labelled",
    },
}


def compute_metrics(
    *,
    config: ExperimentConfig,
    bundle: DatasetBundle,
    plan: Sequence[Any],
    latest_results: Sequence[Mapping[str, Any]],
    requests: Sequence[Mapping[str, Any]],
    usage: Mapping[str, Any],
    all_attempts: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    system_tasks = _planned_system_tasks(plan)
    results_index = _latest_index(latest_results)
    formal = _classification_section(system_tasks, results_index, bundle, formal=True)
    preliminary = _classification_section(system_tasks, results_index, bundle, formal=False)
    pairs_formal = _pair_section(system_tasks, results_index, bundle, formal=True)
    pairs_prelim = _pair_section(system_tasks, results_index, bundle, formal=False)
    availability = bundle.annotation.availability({case.alert.id for case in bundle.cases})
    metrics = {
        "schema_version": "tracepilot-metrics/1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "experiment_id": config.effective_experiment_id,
        "dataset_id": bundle.dataset_id,
        "label_status": {
            "formal_classification": formal["status"],
            "formal_reason": formal["reason"],
            "counts": availability["counts"],
            "approved_count": availability["approved_count"],
            "excluded": availability["excluded"],
            "reasons": availability["reasons"],
        },
        "systems": sorted(system_tasks),
        "classification": {
            "formal": formal,
            "preliminary": preliminary,
        },
        "pair_metrics": {
            "formal": pairs_formal,
            "preliminary": pairs_prelim,
            "stability_all_outputs": _stability_section(system_tasks, results_index),
        },
        "agent_behavior": _behavior_section(system_tasks, results_index),
        "evidence_citations": _evidence_section(system_tasks, results_index, bundle),
        "retrieval": compute_retrieval_metrics(
            eval_path=config.retrieval_eval_path,
            top_k=config.retrieval_top_k,
        ),
        "performance_cost": {
            "systems": _performance_cost_section(
                system_tasks, results_index, requests, formal
            ),
            "usage_totals": usage.get("totals") if usage else None,
            "usage_note": usage.get("cost_basis") if usage else None,
        },
        "attempt_summary": {
            "planned_tasks": len(plan),
            "latest_results": len(latest_results),
            "all_attempt_records": len(all_attempts or []),
            "request_records": len(requests),
            "attempts_by_status": dict(
                sorted(
                    Counter(
                        str(row.get("run_status") or "unknown")
                        for row in (all_attempts or latest_results)
                    ).items()
                )
            ),
            "duplicate_execution_task_count": sum(
                1
                for task in plan
                if sum(
                    1
                    for row in (all_attempts or [])
                    if str(row.get("task_id")) == task.task_id
                )
                > 1
            ),
        },
        "definitions": DEFINITIONS,
    }
    return metrics
