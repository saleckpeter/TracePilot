"""Independent, model-free recomputation of an experiment directory.

This module deliberately does not import the report/metrics implementation.  It
reads only the saved per-case records, annotations, pairs and usage summary,
recomputes headline metrics, and checks the generated CSV files for agreement.
"""

from __future__ import annotations

from collections import defaultdict
from collections import Counter
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import statistics
from typing import Any, Mapping, Sequence


CLASSES = ("malicious", "suspicious", "benign")
BAD_STATUSES = {
    "pending_verification",
    "schema_validation_failed",
    "model_call_failed",
    "execution_failed",
    "configuration_failed",
    "missing",
}


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _ratio(n: int, d: int) -> float | None:
    return round(n / d, 4) if d else None


def _close(a: Any, b: Any, tol: float = 5e-5) -> bool:
    if a is None or b is None:
        return a is b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return abs(float(a) - float(b)) <= tol
    return a == b


def _scored(result: Mapping[str, Any] | None) -> bool:
    return (
        result is not None
        and result.get("run_status") not in BAD_STATUSES
        and isinstance(result.get("output"), dict)
    )


def _label_eligible(record: Mapping[str, Any] | None, *, formal: bool) -> bool:
    if not record or record.get("expected_verdict") not in CLASSES:
        return False
    if formal:
        return bool(
            record.get("review_status") == "approved"
            and record.get("human_confirmed") is True
        )
    return record.get("review_status") != "approved"


def _classification(
    tasks: Sequence[Mapping[str, Any]],
    latest: Mapping[str, Mapping[str, Any]],
    annotations: Mapping[str, Mapping[str, Any]],
    *,
    formal: bool,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    systems: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for task in tasks:
        systems[f"{task['model_alias']}::{task['group']}"].append(task)
    results: dict[str, dict[str, Any]] = {}
    for system, system_tasks in systems.items():
        eligible = [
            task for task in system_tasks
            if _label_eligible(annotations.get(task["alert_id"]), formal=formal)
        ]
        if not eligible:
            results[system] = {"available": False, "n_planned_runs": 0}
            continue
        confusion = {cls: {other: 0 for other in (*CLASSES, "FAILED")} for cls in CLASSES}
        counts = {cls: {"tp": 0, "fp": 0, "fn": 0, "support": 0, "predicted": 0} for cls in CLASSES}
        correct = scored = failed = false_benign = false_auto = non_benign = needs_review = 0
        for task in eligible:
            expected = str(annotations[task["alert_id"]]["expected_verdict"])
            counts[expected]["support"] += 1
            if expected != "benign":
                non_benign += 1
            result = latest.get(task["task_id"])
            if not _scored(result):
                failed += 1
                confusion[expected]["FAILED"] += 1
                continue
            output = result.get("output") or {}
            predicted = str(output.get("verdict"))
            if predicted not in CLASSES:
                failed += 1
                confusion[expected]["FAILED"] += 1
                continue
            scored += 1
            counts[predicted]["predicted"] += 1
            confusion[expected][predicted] += 1
            if predicted == expected:
                correct += 1
                counts[expected]["tp"] += 1
            else:
                counts[expected]["fn"] += 1
                counts[predicted]["fp"] += 1
            if expected != "benign" and predicted == "benign":
                false_benign += 1
                if result.get("run_status") == "completed":
                    false_auto += 1
            if result.get("run_status") == "needs_review":
                needs_review += 1
        per_class = {}
        f1s = []
        for cls in CLASSES:
            c = counts[cls]
            precision = _ratio(c["tp"], c["tp"] + c["fp"])
            recall = _ratio(c["tp"], c["support"])
            if precision is not None and recall is not None and precision + recall > 0:
                f1 = round(2 * precision * recall / (precision + recall), 4)
            else:
                f1 = 0.0 if c["support"] > 0 else None
            if c["support"] > 0 and f1 is not None:
                f1s.append(f1)
            per_class[cls] = {**c, "precision": precision, "recall": recall, "f1": f1}
        results[system] = {
            "available": True,
            "n_planned_runs": len(eligible),
            "n_scored_outputs": scored,
            "n_missing_or_failed_runs": failed,
            "n_needs_review": needs_review,
            "n_correct": correct,
            "accuracy": _ratio(correct, len(eligible)),
            "conditional_accuracy": _ratio(correct, scored),
            "per_class": per_class,
            "macro_f1": round(sum(f1s) / len(f1s), 4) if f1s else None,
            "confusion_matrix": confusion,
            "malicious_recall": per_class["malicious"]["recall"],
            "false_benign_rate": _ratio(false_benign, non_benign),
            "false_auto_pass_rate": _ratio(false_auto, non_benign),
            "false_benign_predictions": false_benign,
            "false_auto_pass_count": false_auto,
            "non_benign_expected": non_benign,
        }
    return (results, systems)


def _pair_counts(
    tasks: Sequence[Mapping[str, Any]],
    latest: Mapping[str, Mapping[str, Any]],
    annotations: Mapping[str, Mapping[str, Any]],
    pairs: Sequence[Mapping[str, Any]],
    *,
    formal: bool,
) -> dict[str, Any]:
    systems: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for task in tasks:
        systems[f"{task['model_alias']}::{task['group']}"].append(task)
    out: dict[str, Any] = {}
    for system, system_tasks in systems.items():
        rounds = sorted({int(task["round"]) for task in system_tasks})
        by_round_task = {(int(task["round"]), task["alert_id"]): task for task in system_tasks}
        eligible_pairs = [
            pair
            for pair in pairs
            if all(
                _label_eligible(annotations.get(str((pair.get("alert_ids") or {}).get(side))), formal=formal)
                for side in ("base", "changed")
            )
        ]
        if not eligible_pairs or not rounds:
            out[system] = {"available": False, "pair_count_eligible": 0}
            continue
        both = both_scored = causal = direction_ok = irrelevant = consistent = consistent_correct = 0
        false_benign = false_release = failed = needs_review = 0
        for pair in eligible_pairs:
            ids = pair.get("alert_ids") or {}
            base_id, changed_id = str(ids.get("base")), str(ids.get("changed"))
            for number in rounds:
                views = []
                for alert_id in (base_id, changed_id):
                    task = by_round_task.get((number, alert_id))
                    result = latest.get(task["task_id"]) if task else None
                    scored = _scored(result)
                    output = (result or {}).get("output") if scored else None
                    predicted = output.get("verdict") if isinstance(output, dict) else None
                    expected = str(annotations[alert_id]["expected_verdict"])
                    views.append(
                        {
                            "scored": scored,
                            "predicted": predicted,
                            "expected": expected,
                            "correct": bool(scored and predicted == expected),
                            "completed": (result or {}).get("run_status") == "completed",
                            "status": (result or {}).get("run_status"),
                        }
                    )
                base, changed = views
                both_correct = base["correct"] and changed["correct"]
                both_scored += int(base["scored"] and changed["scored"])
                both += int(both_correct)
                if pair.get("expected_change"):
                    causal += 1
                    direction_ok += int(both_correct)
                else:
                    irrelevant += 1
                    same = base["scored"] and changed["scored"] and base["predicted"] == changed["predicted"]
                    consistent += int(same)
                    consistent_correct += int(same and both_correct)
                for item in views:
                    if item["status"] == "needs_review":
                        needs_review += 1
                    failed += int(not item["scored"])
                    if item["scored"] and item["expected"] != "benign" and item["predicted"] == "benign":
                        false_benign += 1
                        false_release += int(item["completed"])
        samples = len(eligible_pairs) * len(rounds)
        out[system] = {
            "available": True,
            "pair_count_eligible": len(eligible_pairs),
            "round_count": len(rounds),
            "pair_round_samples": samples,
            "both_correct_pairs": both,
            "both_correct_rate": _ratio(both, samples),
            "both_scored": both_scored,
            "change_direction_correct_pairs": direction_ok,
            "change_direction_accuracy": _ratio(direction_ok, causal),
            "irrelevant_consistent_pairs": consistent,
            "irrelevant_consistency_rate": _ratio(consistent, irrelevant),
            "irrelevant_consistent_and_correct_pairs": consistent_correct,
            "irrelevant_consistent_and_correct_rate": _ratio(consistent_correct, irrelevant),
            "false_benign_predictions": false_benign,
            "false_release_count": false_release,
            "failed_runs": failed,
            "needs_review_runs": needs_review,
        }
    return out


def _bool_from_csv(value: str) -> bool | str:
    if value == "True":
        return True
    if value == "False":
        return False
    return ""


TOKEN_FIELDS = (
    "input_tokens",
    "output_tokens",
    "total_tokens",
    "cache_hit_tokens",
    "cache_miss_tokens",
    "reasoning_tokens",
)


def _verify_manifest_hashes(
    directory: Path, manifest: Mapping[str, Any], errors: list[str]
) -> None:
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, Mapping):
        errors.append("manifest.artifacts is missing; cannot verify file hashes")
        return
    for name, info in artifacts.items():
        if name == "manifest.json":
            continue
        path = directory / name
        if not path.is_file():
            errors.append(f"manifest artifact missing: {name}")
            continue
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        expected = info.get("sha256") if isinstance(info, Mapping) else None
        if actual != expected:
            errors.append(f"manifest artifact hash mismatch: {name}")


def _recompute_retrieval(
    stored_retrieval: Mapping[str, Any] | None, errors: list[str]
) -> dict[str, Any]:
    """Re-run the fixed retrieval benchmark locally and compare stored aggregates."""
    if not isinstance(stored_retrieval, Mapping):
        errors.append("metrics.retrieval is missing")
        return {"available": False}
    from .rag import SecurityKnowledgeBase
    from .retrieval_evaluation import DEFAULT_RETRIEVAL_EVAL_PATH, MODE_CONFIG, load_retrieval_eval

    path = Path(str(stored_retrieval.get("dataset_path") or DEFAULT_RETRIEVAL_EVAL_PATH))
    try:
        dataset = load_retrieval_eval(path)
        kb = SecurityKnowledgeBase()
        kb.load()
    except Exception as error:
        if stored_retrieval.get("available"):
            errors.append(f"retrieval benchmark cannot be recomputed: {type(error).__name__}: {error}")
        return {"available": False, "reason": str(error)}
    if not stored_retrieval.get("available"):
        errors.append("metrics.retrieval claims unavailable but the benchmark data loaded")
        return {"available": False}
    depth = int(stored_retrieval.get("evaluated_depth") or 5)
    if depth < 5 or depth > 8:
        errors.append(f"metrics.retrieval evaluated_depth is invalid: {depth}")
        return {"available": False}
    recomputed_modes: dict[str, Any] = {}
    stored_modes = stored_retrieval.get("modes") or {}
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
            top3, top5 = returned[:3], returned[:5]
            first_rank = next(
                (index for index, chunk_id in enumerate(top3, start=1) if chunk_id in acceptable),
                None,
            ) if answerable else None
            rows.append(
                {
                    "answerable": answerable,
                    "hit_at_3": bool(answerable and first_rank is not None),
                    "hit_at_5": bool(answerable and any(cid in acceptable for cid in top5)),
                    "mrr_at_3": 1 / first_rank if first_rank else (0.0 if answerable else None),
                    "recall_at_3": len(acceptable & set(top3)) / len(acceptable) if answerable and acceptable else None,
                    "recall_at_5": len(acceptable & set(top5)) / len(acceptable) if answerable and acceptable else None,
                    "false_recall_at_3": bool(any(top3)) if not answerable else None,
                    "false_recall_at_5": bool(any(top5)) if not answerable else None,
                }
            )
        ans = [row for row in rows if row["answerable"]]
        ood = [row for row in rows if not row["answerable"]]

        def mean(field: str, records: list[dict[str, Any]]) -> float | None:
            values = [float(row[field]) for row in records if row.get(field) is not None]
            return round(sum(values) / len(values), 4) if values else None

        computed = {
            "answerable_count": len(ans),
            "out_of_domain_count": len(ood),
            "hit_at_3_hits": sum(int(row["hit_at_3"]) for row in ans),
            "hit_at_3": _ratio(sum(int(row["hit_at_3"]) for row in ans), len(ans)),
            "hit_at_5_hits": sum(int(row["hit_at_5"]) for row in ans),
            "hit_at_5": _ratio(sum(int(row["hit_at_5"]) for row in ans), len(ans)),
            "mrr_at_3": mean("mrr_at_3", ans),
            "recall_at_3": mean("recall_at_3", ans),
            "recall_at_5": mean("recall_at_5", ans),
            "out_of_domain_false_recalls_at_3": sum(int(row["false_recall_at_3"]) for row in ood),
            "out_of_domain_false_recall_rate_at_3": _ratio(
                sum(int(row["false_recall_at_3"]) for row in ood), len(ood)
            ),
            "out_of_domain_false_recalls_at_5": sum(int(row["false_recall_at_5"]) for row in ood),
            "out_of_domain_false_recall_rate_at_5": _ratio(
                sum(int(row["false_recall_at_5"]) for row in ood), len(ood)
            ),
        }
        stored_mode = stored_modes.get(mode_name)
        if not isinstance(stored_mode, Mapping):
            errors.append(f"metrics.retrieval.modes.{mode_name} is missing")
        else:
            for field, computed_value in computed.items():
                stored_value = stored_mode.get(field)
                if not _close(computed_value, stored_value):
                    errors.append(
                        f"retrieval.{mode_name}.{field}: recomputed={computed_value!r} stored={stored_value!r}"
                    )
        recomputed_modes[mode_name] = computed
    return {
        "available": True,
        "dataset_path": str(path),
        "evaluated_depth": depth,
        "modes": recomputed_modes,
    }


def _usage_tokens(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for field in TOKEN_FIELDS:
        values = [
            int(row[field])
            for row in rows
            if isinstance(row.get(field), int) and not isinstance(row.get(field), bool)
        ]
        result[f"{field}_known"] = sum(values) if values else None
        result[f"{field}_missing_requests"] = len(rows) - len(values)
    result["complete_requests"] = sum(1 for row in rows if row.get("usage_complete"))
    result["incomplete_requests"] = len(rows) - result["complete_requests"]
    return result


def _usage_cost(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    estimated = [row for row in rows if row.get("cost_available")]
    unknown = [
        row
        for row in rows
        if not row.get("cost_available")
        and row.get("usage_source") != "not_applicable_local_model"
    ]
    currencies = sorted({str(row.get("currency")) for row in estimated if row.get("currency")})
    available = bool(estimated) and not unknown and len(estimated) == len(rows)
    return {
        "available": available,
        "estimated_cost": (
            round(sum(float(row["estimated_cost"]) for row in estimated), 8)
            if estimated and len(currencies) <= 1
            else None
        ),
        "currency": currencies[0] if len(currencies) == 1 else ("mixed" if currencies else None),
        "requests_with_estimate": len(estimated),
        "requests_without_estimate": len(unknown),
    }


def _usage_scope(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    real = [
        row for row in rows
        if not row.get("simulated") and row.get("usage_source") != "not_applicable_local_model"
    ]
    simulated = [row for row in rows if row.get("simulated")]
    local = [row for row in rows if row.get("usage_source") == "not_applicable_local_model"]
    known_real = sum(1 for row in real if row.get("usage_complete"))
    known_sim = sum(1 for row in simulated if row.get("usage_complete"))
    return {
        "request_count": len(rows),
        "request_count_real_provider": len(real),
        "request_count_simulated": len(simulated),
        "request_count_local_not_applicable": len(local),
        "requests_with_known_usage_real": known_real,
        "requests_with_unknown_usage_real": len(real) - known_real,
        "requests_with_known_usage_simulated": known_sim,
        "requests_with_unknown_usage_simulated": len(simulated) - known_sim,
        "tokens_real_known": _usage_tokens(real),
        "tokens_simulated_known": _usage_tokens(simulated),
        "token_usage_unknown_requests": (len(real) - known_real) + (len(simulated) - known_sim),
        "estimated_cost_real": _usage_cost(real),
        "estimated_cost_simulated": _usage_cost(simulated),
        "simulated_usage_present": bool(simulated),
    }


def _compare_usage_scope(
    path: str,
    stored: Mapping[str, Any] | None,
    expected: Mapping[str, Any],
    errors: list[str],
) -> None:
    if not isinstance(stored, Mapping):
        errors.append(f"{path} is missing")
        return
    scalar_fields = (
        "request_count",
        "request_count_real_provider",
        "request_count_simulated",
        "request_count_local_not_applicable",
        "requests_with_known_usage_real",
        "requests_with_unknown_usage_real",
        "requests_with_known_usage_simulated",
        "requests_with_unknown_usage_simulated",
        "token_usage_unknown_requests",
        "simulated_usage_present",
    )
    for field in scalar_fields:
        if stored.get(field) != expected.get(field):
            errors.append(
                f"{path}.{field}: recomputed={expected.get(field)!r} stored={stored.get(field)!r}"
            )
    for token_key in ("tokens_real_known", "tokens_simulated_known"):
        stored_tokens = stored.get(token_key) or {}
        for field, expected_value in expected[token_key].items():
            if stored_tokens.get(field) != expected_value:
                errors.append(
                    f"{path}.{token_key}.{field}: recomputed={expected_value!r} "
                    f"stored={stored_tokens.get(field)!r}"
                )
    for cost_key in ("estimated_cost_real", "estimated_cost_simulated"):
        stored_cost = stored.get(cost_key) or {}
        for field, expected_value in expected[cost_key].items():
            if not _close(expected_value, stored_cost.get(field)):
                errors.append(
                    f"{path}.{cost_key}.{field}: recomputed={expected_value!r} "
                    f"stored={stored_cost.get(field)!r}"
                )


def _request_token_arithmetic(request: Mapping[str, Any], errors: list[str]) -> None:
    request_id = str(request.get("request_id"))
    input_tokens = request.get("input_tokens")
    output_tokens = request.get("output_tokens")
    total_tokens = request.get("total_tokens")
    if all(isinstance(value, int) for value in (input_tokens, output_tokens, total_tokens)):
        if total_tokens != input_tokens + output_tokens:
            errors.append(
                f"request {request_id}: total_tokens != input_tokens + output_tokens"
            )
    cache_hit = request.get("cache_hit_tokens")
    cache_miss = request.get("cache_miss_tokens")
    if isinstance(cache_hit, int) and isinstance(cache_miss, int) and isinstance(input_tokens, int):
        if cache_hit + cache_miss != input_tokens:
            errors.append(
                f"request {request_id}: cache_hit + cache_miss != input_tokens"
            )
    if isinstance(cache_hit, int) and isinstance(input_tokens, int) and cache_hit > input_tokens:
        errors.append(f"request {request_id}: cache_hit_tokens exceeds input_tokens")
    reasoning = request.get("reasoning_tokens")
    if isinstance(reasoning, int) and isinstance(output_tokens, int) and reasoning > output_tokens:
        errors.append(f"request {request_id}: reasoning_tokens exceeds output_tokens")
    if reasoning is not None and request.get("reasoning_is_subset_of_output") is not True:
        errors.append(f"request {request_id}: reasoning subset flag is not true")
    cost = request.get("cost") or {}
    if cost.get("available") and isinstance(cost.get("estimated_cost"), (int, float)):
        rates = cost.get("rates_per_million") or {}
        if all(isinstance(value, int) for value in (input_tokens, output_tokens)):
            input_rate = rates.get("input") or 0
            output_rate = rates.get("output") or 0
            if isinstance(cache_hit, int) and rates.get("cache_hit") is not None:
                miss = cache_miss if isinstance(cache_miss, int) else input_tokens - cache_hit
                miss_rate = rates.get("cache_miss")
                if miss_rate is None:
                    miss_rate = input_rate
                input_cost = (cache_hit * rates["cache_hit"] + miss * miss_rate) / 1_000_000
            else:
                input_cost = input_tokens * input_rate / 1_000_000
            output_cost = output_tokens * output_rate / 1_000_000
            expected_cost = round(input_cost + output_cost, 8)
            if abs(float(cost["estimated_cost"]) - expected_cost) > 5e-8:
                errors.append(
                    f"request {request_id}: estimated_cost {cost['estimated_cost']} != "
                    f"token-rate arithmetic {expected_cost}"
                )


def _compare_request_rows(
    saved: Mapping[str, Any],
    ledger: Mapping[str, Any],
    errors: list[str],
) -> None:
    request_id = str(saved.get("request_id"))
    for field in (
        "task_id",
        "attempt",
        "group",
        "model_alias",
        "provider",
        "requested_model",
        "round",
        "alert_id",
        "status",
        "simulated",
        "usage_source",
        "input_tokens",
        "output_tokens",
        "total_tokens",
        "cache_hit_tokens",
        "cache_miss_tokens",
        "reasoning_tokens",
        "billing_status",
    ):
        if saved.get(field) != ledger.get(field):
            errors.append(
                f"usage request {request_id}.{field}: ledger={ledger.get(field)!r} "
                f"saved_attempt={saved.get(field)!r}"
            )
    for field in ("duration_ms",):
        if not _close(saved.get(field), ledger.get(field), tol=5e-4):
            errors.append(f"usage request {request_id}.{field} disagrees with saved attempt")
    expected_complete = all(
        isinstance(saved.get(field), int) and not isinstance(saved.get(field), bool)
        for field in ("input_tokens", "output_tokens", "total_tokens")
    )
    if ledger.get("usage_complete") is not expected_complete:
        errors.append(f"usage request {request_id}.usage_complete inconsistent with saved tokens")
    cost = saved.get("cost") or {}
    if ledger.get("cost_available") is not bool(cost.get("available")):
        errors.append(f"usage request {request_id}.cost_available inconsistent with saved cost")
    if not _close(ledger.get("estimated_cost"), cost.get("estimated_cost"), tol=1e-8):
        errors.append(f"usage request {request_id}.estimated_cost inconsistent with saved cost")
    if ledger.get("currency") != cost.get("currency"):
        errors.append(f"usage request {request_id}.currency inconsistent with saved cost")
    if ledger.get("cost_basis") != cost.get("cost_basis"):
        errors.append(f"usage request {request_id}.cost_basis inconsistent with saved cost")
    if ledger.get("cost_reason") != cost.get("reason"):
        errors.append(f"usage request {request_id}.cost_reason inconsistent with saved cost")
    _request_token_arithmetic(saved, errors)


def recompute_experiment(
    experiment_dir: str | Path,
    *,
    write: bool = True,
) -> dict[str, Any]:
    directory = Path(experiment_dir).resolve()
    errors: list[str] = []
    try:
        results = _read_json(directory / "results.json")
        metrics = _read_json(directory / "metrics.json")
        usage = _read_json(directory / "usage.json")
        manifest = _read_json(directory / "manifest.json")
    except (OSError, json.JSONDecodeError) as error:
        return {"ok": False, "errors": [f"cannot read artifacts: {error}"], "experiment_dir": str(directory)}
    _verify_manifest_hashes(directory, manifest, errors)
    tasks = results.get("planned_tasks") or []
    latest = {str(item["task_id"]): item for item in results.get("latest_results") or []}
    annotations = {
        str(item["case_id"]): item for item in results.get("annotation_records") or []
    }
    pairs = results.get("pairs") or []
    if manifest.get("experiment_id") != results.get("experiment_id"):
        errors.append("manifest and results experiment_id differ")

    # Latest results must be exactly the highest attempt per task and all
    # attempts must be accounted for.
    attempts_by_task: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for attempt in results.get("all_attempts") or []:
        attempts_by_task[str(attempt.get("task_id"))].append(attempt)
    for task_id, attempts in attempts_by_task.items():
        attempts_sorted = sorted(attempts, key=lambda item: int(item.get("attempt") or 0))
        latest_attempt = latest.get(task_id)
        if latest_attempt is None or latest_attempt != attempts_sorted[-1]:
            errors.append(f"latest_results is not the highest attempt for task {task_id}")

    label_status_stored = metrics.get("label_status") or {}
    expected_label_counts = {status: 0 for status in ("pending", "draft", "reviewed", "disputed", "approved")}
    for record in annotations.values():
        status = str(record.get("review_status") or "pending")
        expected_label_counts[status] = expected_label_counts.get(status, 0) + 1
    expected_formal_status = (
        "available"
        if any(_label_eligible(record, formal=True) for record in annotations.values())
        else "unavailable"
    )
    if (metrics.get("classification") or {}).get("formal", {}).get("status") != expected_formal_status:
        errors.append("metrics.classification.formal.status contradicts approved label eligibility")
    if label_status_stored.get("formal_classification") != expected_formal_status:
        errors.append("metrics.label_status.formal_classification contradicts approved label eligibility")
    if label_status_stored.get("counts") != expected_label_counts:
        errors.append(
            f"metrics.label_status.counts mismatch: recomputed={expected_label_counts!r} "
            f"stored={label_status_stored.get('counts')!r}"
        )
    expected_approved_count = sum(
        1 for record in annotations.values() if _label_eligible(record, formal=True)
    )
    if label_status_stored.get("approved_count") != expected_approved_count:
        errors.append("metrics.label_status.approved_count mismatch")

    attempt_summary = metrics.get("attempt_summary") or {}
    expected_attempt_summary = {
        "planned_tasks": len(tasks),
        "latest_results": len(latest),
        "all_attempt_records": len(results.get("all_attempts") or []),
        "request_records": len(usage.get("by_request") or []),
        "duplicate_execution_task_count": sum(
            1 for attempts in attempts_by_task.values() if len(attempts) > 1
        ),
    }
    for field, expected_value in expected_attempt_summary.items():
        if attempt_summary.get(field) != expected_value:
            errors.append(
                f"metrics.attempt_summary.{field}: recomputed={expected_value!r} "
                f"stored={attempt_summary.get(field)!r}"
            )

    formal_cls, systems = _classification(tasks, latest, annotations, formal=True)
    prelim_cls, _ = _classification(tasks, latest, annotations, formal=False)
    for mode_name, recomputed in (("formal", formal_cls), ("preliminary", prelim_cls)):
        stored = ((metrics.get("classification") or {}).get(mode_name) or {}).get("systems") or {}
        for system, payload in recomputed.items():
            if not payload.get("available"):
                continue
            stored_payload = (stored.get(system) or {}).get("pooled") or {}
            for field in (
                "accuracy",
                "conditional_accuracy",
                "macro_f1",
                "malicious_recall",
                "false_auto_pass_rate",
                "n_planned_runs",
                "n_scored_outputs",
                "n_correct",
            ):
                if not _close(payload.get(field), stored_payload.get(field)):
                    errors.append(
                        f"{mode_name}.{system}.{field}: recomputed={payload.get(field)!r} "
                        f"stored={stored_payload.get(field)!r}"
                    )
            for cls in CLASSES:
                if payload["per_class"][cls]["support"] != ((stored_payload.get("per_class") or {}).get(cls) or {}).get("support"):
                    errors.append(f"{mode_name}.{system}.{cls}.support mismatch")

    pair_formal = _pair_counts(tasks, latest, annotations, pairs, formal=True)
    pair_prelim = _pair_counts(tasks, latest, annotations, pairs, formal=False)
    for mode_name, recomputed in (("formal", pair_formal), ("preliminary", pair_prelim)):
        stored = ((metrics.get("pair_metrics") or {}).get(mode_name) or {}).get("systems") or {}
        for system, payload in recomputed.items():
            if not payload.get("available"):
                continue
            stored_payload = stored.get(system) or {}
            for field in (
                "pair_count_eligible",
                "pair_round_samples",
                "both_correct_pairs",
                "both_correct_rate",
                "change_direction_accuracy",
                "irrelevant_consistency_rate",
                "irrelevant_consistent_and_correct_rate",
                "false_benign_predictions",
                "false_release_count",
                "failed_runs",
            ):
                if not _close(payload.get(field), stored_payload.get(field)):
                    errors.append(
                        f"pair.{mode_name}.{system}.{field}: recomputed={payload.get(field)!r} "
                        f"stored={stored_payload.get(field)!r}"
                    )

    # Agent behavior headline checks.
    for system, system_tasks in systems.items():
        n = len(system_tasks)
        validation = 0
        calls = 0
        latencies: list[float] = []
        for task in system_tasks:
            result = latest.get(task["task_id"])
            if result is None:
                continue
            if result.get("run_status") == "completed":
                validation += 1
            calls += len(result.get("tool_calls") or [])
            if isinstance(result.get("latency_ms"), (int, float)):
                latencies.append(float(result["latency_ms"]))
        stored_behavior = (metrics.get("agent_behavior") or {}).get(system) or {}
        if not _close(_ratio(validation, n), stored_behavior.get("validation_pass_rate")):
            errors.append(f"agent_behavior.{system}.validation_pass_rate mismatch")
        if not _close(round(calls / n, 4) if n else None, stored_behavior.get("average_tool_calls")):
            errors.append(f"agent_behavior.{system}.average_tool_calls mismatch")
        stored_latency = (((metrics.get("performance_cost") or {}).get("systems") or {}).get(system) or {}).get("latency_ms") or {}
        mean_latency = round(sum(latencies) / len(latencies), 3) if latencies else None
        if not _close(mean_latency, stored_latency.get("mean")):
            errors.append(f"performance_cost.{system}.latency.mean mismatch")

    # Usage totals vs per-request list.
    by_request = usage.get("by_request") or []
    totals = usage.get("totals") or {}
    if len(by_request) != totals.get("request_count"):
        errors.append(
            f"usage.by_request length {len(by_request)} != totals.request_count {totals.get('request_count')}"
        )
    ledger_scope = _usage_scope(by_request)
    _compare_usage_scope("usage.totals", totals, ledger_scope, errors)
    # Recompute every grouping from the same request ledger, not just totals.
    group_specs = (
        ("by_case", lambda row: str(row.get("alert_id") or "unknown")),
        ("by_group", lambda row: str(row.get("group") or "unknown")),
        (
            "by_model",
            lambda row: str(row.get("model_alias") or row.get("requested_model") or "unknown"),
        ),
        ("by_round", lambda row: str(row.get("round") or "unknown")),
        (
            "by_batch",
            lambda row: str(
                row.get("batch_id")
                or (f"round-{row.get('round')}" if row.get("round") is not None else "unknown")
            ),
        ),
    )
    for group_name, key_func in group_specs:
        buckets: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
        for row in by_request:
            buckets[key_func(row)].append(row)
        stored_groups = usage.get(group_name) or {}
        if set(stored_groups) != set(buckets):
            errors.append(
                f"usage.{group_name} keys differ from recomputed ledger groups "
                f"(missing={sorted(set(buckets) - set(stored_groups))[:5]} "
                f"extra={sorted(set(stored_groups) - set(buckets))[:5]})"
            )
        for key, rows in buckets.items():
            if key in stored_groups:
                _compare_usage_scope(
                    f"usage.{group_name}.{key}",
                    stored_groups[key],
                    _usage_scope(rows),
                    errors,
                )
    experiment_key = str(usage.get("experiment_id") or "")
    expected_by_experiment = (
        {experiment_key: _usage_scope(by_request)} if experiment_key else {}
    )
    stored_by_experiment = usage.get("by_experiment") or {}
    if set(stored_by_experiment) != set(expected_by_experiment):
        errors.append("usage.by_experiment keys differ from the experiment ledger")
    for key, expected_scope in expected_by_experiment.items():
        if key in stored_by_experiment:
            _compare_usage_scope(
                f"usage.by_experiment.{key}",
                stored_by_experiment[key],
                expected_scope,
                errors,
            )
    # Every ledger request must correspond to a saved task attempt, with the
    # same identity fields. This cross-checks the "per task/attempt/request"
    # chain rather than trusting usage totals alone.
    result_requests: dict[str, Mapping[str, Any]] = {}
    for attempt in results.get("all_attempts") or []:
        for request in attempt.get("requests") or []:
            request_id = str(request.get("request_id") or "")
            if not request_id:
                errors.append(f"task {attempt.get('task_id')} attempt {attempt.get('attempt')} has a request without request_id")
            elif request_id in result_requests:
                errors.append(f"duplicate request_id in results.json: {request_id}")
            else:
                result_requests[request_id] = request
    usage_request_ids = {str(row.get("request_id")) for row in by_request}
    if len(usage_request_ids) != len(by_request):
        errors.append("usage.by_request contains duplicate request_id rows")
    if set(result_requests) != usage_request_ids:
        errors.append(
            f"usage.by_request request IDs differ from results attempts "
            f"(results={len(result_requests)} usage={len(by_request)})"
        )
    for request_id in sorted(set(result_requests) & usage_request_ids):
        saved = result_requests[request_id]
        ledger = next(row for row in by_request if str(row.get("request_id")) == request_id)
        _compare_request_rows(saved, ledger, errors)

    # cases.csv and failures.csv agreement with raw records.
    cases_path = directory / "cases.csv"
    failures_path = directory / "failures.csv"
    with cases_path.open(encoding="utf-8", newline="") as handle:
        case_rows = list(csv.DictReader(handle))
    if len(case_rows) != len(tasks):
        errors.append(f"cases.csv rows {len(case_rows)} != planned tasks {len(tasks)}")
    by_task_id = {row["task_id"]: row for row in case_rows}
    if len(by_task_id) != len(case_rows):
        errors.append("cases.csv contains duplicate task_id rows")
    expected_failure_keys: Counter[tuple[str, str]] = Counter()
    for task in tasks:
        row = by_task_id.get(task["task_id"])
        if row is None:
            errors.append(f"cases.csv missing task {task['task_id']}")
            continue
        result = latest.get(task["task_id"])
        status = str((result or {}).get("run_status", "missing"))
        record = annotations.get(task["alert_id"]) or {}
        expected = record.get("expected_verdict")
        formal = bool(
            record.get("review_status") == "approved"
            and record.get("human_confirmed") is True
            and expected is not None
        )
        scored = _scored(result)
        output = (result or {}).get("output") if scored else None
        checks = (result or {}).get("checks") or {}
        predicted = (output or {}).get("verdict") if isinstance(output, dict) else None
        correct = bool(scored and expected is not None and predicted == expected)
        comparisons = {
            "alert_id": (row["alert_id"], task["alert_id"]),
            "group": (row["group"], task["group"]),
            "model_alias": (row["model_alias"], task["model_alias"]),
            "round": (str(row["round"]), str(task["round"])),
            "run_status": (row["run_status"], status),
            "predicted_verdict": (row["predicted_verdict"], predicted or ""),
            "expected_verdict": (row["expected_verdict"], expected or ""),
            "label_review_status": (row["label_review_status"], record.get("review_status") or "pending"),
            "label_is_formal": (_bool_from_csv(row["label_is_formal"]), formal),
            "scored_output": (_bool_from_csv(row["scored_output"]), scored),
            "correct_formal": (_bool_from_csv(row["correct_formal"]), bool(correct) if formal else ""),
            "correct_preliminary": (
                _bool_from_csv(row["correct_preliminary"]),
                bool(correct) if expected is not None and not formal else "",
            ),
            "needs_review": (_bool_from_csv(row["needs_review"]), status == "needs_review"),
            "repair_attempted": (
                _bool_from_csv(row["repair_attempted"]),
                bool(checks.get("repair_attempted")) if result else "",
            ),
            "fact_status": (
                row["fact_status"],
                (checks.get("fact_status") or "") if result else "",
            ),
            "request_count": (str(row["request_count"]), str((result or {}).get("request_count", 0) if result else 0)),
            "billing_status": (
                row["billing_status"],
                (result or {}).get("billing_status", "not_applicable") if result else "not_applicable",
            ),
            "result_attempt": (
                str(row["result_attempt"]),
                str((result or {}).get("attempt", "")) if result else "",
            ),
        }
        for field, (actual_csv, expected_value) in comparisons.items():
            if actual_csv != expected_value:
                errors.append(
                    f"cases.csv {task['task_id']}.{field}: csv={actual_csv!r} expected={expected_value!r}"
                )
        for column, expected_list in (
            ("evidence_ids", (output or {}).get("evidence_ids") or [] if output else []),
            ("citation_ids", (output or {}).get("citation_ids") or [] if output else []),
            (
                "invalid_evidence_ids",
                ((result or {}).get("citation_validation") or {}).get("invalid_evidence_ids") or [],
            ),
            (
                "invalid_citation_ids",
                ((result or {}).get("citation_validation") or {}).get("invalid_citation_ids") or [],
            ),
        ):
            try:
                parsed_csv = json.loads(row[column] or "[]")
            except json.JSONDecodeError:
                errors.append(f"cases.csv {task['task_id']}.{column} is not JSON")
                continue
            if parsed_csv != expected_list:
                errors.append(
                    f"cases.csv {task['task_id']}.{column} disagrees with saved output/validation"
                )
        failure_types = []
        if result is None:
            failure_types.append("missing_result")
        elif status != "completed":
            failure_types.append(status)
        if expected is not None and scored and not correct:
            failure_types.append("wrong_verdict_formal" if formal else "wrong_verdict_preliminary")
        if failure_types:
            expected_failure_keys[(task["task_id"], ";".join(failure_types))] += 1
    with failures_path.open(encoding="utf-8", newline="") as handle:
        failure_rows = list(csv.DictReader(handle))
    actual_failure_keys = Counter(
        (row["task_id"], row["failure_types"]) for row in failure_rows
    )
    if actual_failure_keys != expected_failure_keys:
        missing = sorted(expected_failure_keys - actual_failure_keys)
        extra = sorted(actual_failure_keys - expected_failure_keys)
        errors.append(
            f"failures.csv mismatch: missing={missing[:5]} extra={extra[:5]} "
            f"expected_rows={sum(expected_failure_keys.values())} actual_rows={len(failure_rows)}"
        )

    retrieval_recomputed = _recompute_retrieval(metrics.get("retrieval"), errors)
    recomputed = {
        "schema_version": "tracepilot-recomputed-metrics/1.0",
        "experiment_id": results.get("experiment_id"),
        "recomputed_at": datetime.now(timezone.utc).isoformat(),
        "no_model_called": True,
        "model_call_policy": "reads saved JSON/CSV only; imports no model runtime and calls no APIs",
        "ok": not errors,
        "errors": errors,
        "recomputed": {
            "classification": {"formal": formal_cls, "preliminary": prelim_cls},
            "pair_metrics": {"formal": pair_formal, "preliminary": pair_prelim},
            "retrieval": retrieval_recomputed,
            "usage": {
                "request_count": len(by_request),
                "real_requests": ledger_scope["request_count_real_provider"],
                "simulated_requests": ledger_scope["request_count_simulated"],
                "local_not_applicable_requests": ledger_scope["request_count_local_not_applicable"],
                "unknown_usage_requests": ledger_scope["token_usage_unknown_requests"],
            },
            "csv": {
                "cases_rows": len(case_rows),
                "failure_rows": len(failure_rows),
            },
        },
        "checked_files": [
            "results.json",
            "metrics.json",
            "usage.json",
            "manifest.json",
            "cases.csv",
            "failures.csv",
        ],
        "manifest_config_fingerprint": (manifest.get("config") or {}).get("config_fingerprint"),
    }
    path = directory / "recomputed_metrics.json"
    if write:
        path.write_text(json.dumps(recomputed, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {
        **recomputed,
        "experiment_dir": str(directory),
        "recomputed_metrics_path": str(path) if write else None,
    }
