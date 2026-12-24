"""Contrastive (paired) dataset loading, integrity checks and pair metrics."""
from __future__ import annotations

from collections import Counter
import json
from pathlib import Path
from typing import Any

from .rag import SecurityKnowledgeBase
from .schemas import FAILED_STATUSES, CaseRecord
from .tools import evidence_ids_for_case

PACKAGE_DIR = Path(__file__).resolve().parent
CONTRASTIVE_DIR = PACKAGE_DIR / "data" / "contrastive_pairs"
CONTRASTIVE_CASES_PATH = CONTRASTIVE_DIR / "cases.json"
CONTRASTIVE_LABELS_PATH = CONTRASTIVE_DIR / "labels.json"
CONTRASTIVE_MANIFEST_PATH = CONTRASTIVE_DIR / "manifest.json"
ALLOWED_REVIEW_STATUSES = frozenset({"draft_unreviewed", "approved"})
DOMAINS = ("identity", "endpoint", "data")


class ContrastiveValidationError(ValueError):
    pass


def _load_json(path: Path) -> dict[str, Any]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ContrastiveValidationError(f"Expected a JSON object in {path}")
    return raw


def load_contrastive_labels(path: Path = CONTRASTIVE_LABELS_PATH) -> dict[str, Any]:
    labels = _load_json(path)
    if not isinstance(labels.get("pairs"), list):
        raise ContrastiveValidationError("labels.json must contain a pairs list")
    return labels


def labels_by_alert(labels: dict[str, Any]) -> dict[str, dict[str, Any]]:
    mapping: dict[str, dict[str, Any]] = {}
    for pair in labels["pairs"]:
        for side in ("base", "changed"):
            mapping[str(pair["alert_ids"][side])] = pair
    return mapping


def expected_verdict_map(labels: dict[str, Any]) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for pair in labels["pairs"]:
        for side in ("base", "changed"):
            mapping[str(pair["alert_ids"][side])] = str(
                pair["expected_verdicts"][side]
            )
    return mapping


def aggregate_label_status(labels: dict[str, Any]) -> str:
    statuses = {
        str(pair.get("review_status", "missing")) for pair in labels["pairs"]
    }
    if statuses == {"approved"}:
        return "approved"
    if statuses == {"draft_unreviewed"}:
        return "draft_unreviewed"
    if not statuses:
        return "unlabelled"
    return "mixed"


def validate_contrastive_dataset(
    *,
    cases_path: Path = CONTRASTIVE_CASES_PATH,
    labels_path: Path = CONTRASTIVE_LABELS_PATH,
    manifest_path: Path | None = CONTRASTIVE_MANIFEST_PATH,
) -> dict[str, Any]:
    """Validate structure, labels and anti-leak constraints without a model."""
    import hashlib

    cases_raw = _load_json(cases_path)
    labels = load_contrastive_labels(labels_path)
    errors: list[str] = []

    if cases_raw.get("dataset_id") != labels.get("dataset_id"):
        errors.append("dataset_id mismatch between cases and labels")
    if cases_raw.get("seed") != labels.get("seed"):
        errors.append("seed mismatch between cases and labels")
    if not cases_raw.get("shuffled") or labels.get("shuffle", {}).get("shuffled") is not True:
        errors.append("dataset must declare a fixed-seed shuffle")
    if cases_raw.get("seed") != labels.get("shuffle", {}).get("seed"):
        errors.append("shuffle seed does not match dataset seed")

    raw_cases = cases_raw.get("cases")
    if not isinstance(raw_cases, list):
        raise ContrastiveValidationError("cases.json must contain a cases list")
    cases: dict[str, CaseRecord] = {}
    for raw_case in raw_cases:
        case = CaseRecord.model_validate(raw_case)
        if case.ground_truth is not None or "ground_truth" in raw_case:
            errors.append(f"{case.alert.id}: labels leaked into cases.json")
        if case.alert.id in cases:
            errors.append(f"duplicate alert id {case.alert.id}")
        cases[case.alert.id] = case
        if case.asset is not None and case.asset.signals:
            errors.append(f"{case.alert.id}: asset.signals must be empty")
        for raw_event in raw_case.get("events", []):
            details = raw_event.get("details") or {}
            if details.get("signals"):
                errors.append(f"{case.alert.id}: prefilled event signals are forbidden")
        serialized_alert = json.dumps(
            case.alert.model_dump(mode="json"), ensure_ascii=False
        ).casefold()
        for forbidden in ("benign", "malicious", "suspicious", "误报", "恶意", "可疑"):
            if forbidden in serialized_alert:
                errors.append(
                    f"{case.alert.id}: alert fields contain verdict-leaking token {forbidden!r}"
                )

    event_ids = [event.id for case in cases.values() for event in case.events]
    if len(event_ids) != len(set(event_ids)):
        errors.append("event IDs must be globally unique")

    pairs = labels.get("pairs", [])
    covered_alerts: list[str] = []
    domain_counts: Counter[str] = Counter()
    expected_verdict_counts: Counter[str] = Counter()
    causal_pairs = 0
    irrelevant_pairs = 0
    kb = SecurityKnowledgeBase(knowledge_dir=PACKAGE_DIR / "knowledge")
    kb.load()
    valid_chunks = {chunk.chunk_id for chunk in kb.chunks}

    for pair in pairs:
        pair_id = str(pair.get("pair_id") or "<missing-pair-id>")
        domain = pair.get("domain")
        if domain not in DOMAINS:
            errors.append(f"{pair_id}: invalid domain {domain!r}")
        domain_counts[str(domain)] += 1
        alert_ids = pair.get("alert_ids") or {}
        expected = pair.get("expected_verdicts") or {}
        base_id = str(alert_ids.get("base") or "")
        changed_id = str(alert_ids.get("changed") or "")
        if base_id not in cases or changed_id not in cases or base_id == changed_id:
            errors.append(f"{pair_id}: both base and changed alert IDs must resolve")
            continue
        covered_alerts.extend([base_id, changed_id])
        base_case = cases[base_id]
        changed_case = cases[changed_id]
        for case in (base_case, changed_case):
            if case.alert.kind != domain:
                errors.append(f"{pair_id}: alert.kind does not match domain {domain}")
            expected_verdict_counts[str(expected.get("base" if case is base_case else "changed"))] += 1

        base_expected = expected.get("base")
        changed_expected = expected.get("changed")
        if base_expected not in {"malicious", "suspicious", "benign"} or changed_expected not in {
            "malicious", "suspicious", "benign"
        }:
            errors.append(f"{pair_id}: invalid expected verdict")
        expected_change = bool(pair.get("expected_change"))
        if expected_change:
            causal_pairs += 1
            if base_expected == changed_expected:
                errors.append(f"{pair_id}: expected_change=true but expected verdicts match")
        else:
            irrelevant_pairs += 1
            if base_expected != changed_expected:
                errors.append(f"{pair_id}: expected_change=false but expected verdicts differ")
        if pair.get("change_kind") != ("causal" if expected_change else "irrelevant"):
            errors.append(f"{pair_id}: change_kind must match expected_change")
        if not str(pair.get("label_reason") or "").strip():
            errors.append(f"{pair_id}: label_reason is required")
        if pair.get("review_status") not in ALLOWED_REVIEW_STATUSES:
            errors.append(f"{pair_id}: unknown review_status")
        refs = pair.get("playbook_refs") or []
        if not refs or any(ref not in valid_chunks for ref in refs):
            errors.append(f"{pair_id}: playbook_refs must name existing knowledge chunks")

        base_alert = base_case.alert.model_dump(mode="json", exclude={"id"})
        changed_alert = changed_case.alert.model_dump(mode="json", exclude={"id"})
        if base_alert != changed_alert:
            errors.append(f"{pair_id}: model-visible alert differs beyond the random ID")

        allowed = pair.get("allowed_changes") or {}
        allowed_indices = allowed.get("event_index")
        allowed_detail_fields = set(allowed.get("detail_fields") or [])
        allowed_context_fields = set(allowed.get("context_fields") or [])
        if not isinstance(allowed_indices, int):
            errors.append(f"{pair_id}: allowed_changes.event_index must be an integer")
            continue
        if not allowed_detail_fields or not allowed_detail_fields.issubset({
            key
            for event in base_case.events
            for key in event.details
        } | {
            key
            for event in changed_case.events
            for key in event.details
        }):
            errors.append(f"{pair_id}: allowed detail fields must exist in telemetry")
        if not allowed_context_fields.issubset({"intel"}):
            errors.append(f"{pair_id}: only intel may differ outside events")

        if len(base_case.events) != len(changed_case.events):
            errors.append(f"{pair_id}: event counts differ")
            continue
        changed_indices: set[int] = set()
        for index, (b_event, c_event) in enumerate(
            zip(base_case.events, changed_case.events, strict=True)
        ):
            b_dump = b_event.model_dump(mode="json", exclude={"id"})
            c_dump = c_event.model_dump(mode="json", exclude={"id"})
            if b_dump != c_dump:
                changed_indices.add(index)
                if b_event.message == c_event.message or b_event.raw == c_event.raw:
                    errors.append(
                        f"{pair_id}: event {index} changed structured facts without syncing message/raw text"
                    )
                b_details = b_event.details
                c_details = c_event.details
                diff_keys = {
                    key
                    for key in set(b_details) | set(c_details)
                    if b_details.get(key) != c_details.get(key)
                }
                if diff_keys != allowed_detail_fields:
                    errors.append(
                        f"{pair_id}: event {index} changed detail fields {sorted(diff_keys)}; "
                        f"label declares {sorted(allowed_detail_fields)}"
                    )
        if changed_indices != {allowed_indices}:
            errors.append(
                f"{pair_id}: events changed at {sorted(changed_indices)}; "
                f"label declares only index {allowed_indices}"
            )

        if (
            base_case.asset != changed_case.asset
            or base_case.user_context != changed_case.user_context
            or base_case.related_alerts != changed_case.related_alerts
        ):
            errors.append(f"{pair_id}: non-causal context differs")
        if "intel" not in allowed_context_fields and base_case.intel != changed_case.intel:
            errors.append(f"{pair_id}: intel differs without being declared")

        key_ids = pair.get("key_evidence_ids") or {}
        for side, case in (("base", base_case), ("changed", changed_case)):
            ids = [str(item) for item in (key_ids.get(side) or [])]
            case_evidence = set(evidence_ids_for_case(case))
            if not ids or any(item not in case_evidence for item in ids):
                errors.append(f"{pair_id}: key_evidence_ids.{side} must exist in that case")
            if expected_change and side == "changed":
                changed_event_id = changed_case.events[allowed_indices].id
                if changed_event_id not in ids:
                    errors.append(f"{pair_id}: changed event ID must be a key evidence ID")

    if len(cases) != 24:
        errors.append(f"expected 24 cases, got {len(cases)}")
    if len(pairs) != 12:
        errors.append(f"expected 12 pairs, got {len(pairs)}")
    if len(covered_alerts) != len(set(covered_alerts)) or set(covered_alerts) != set(cases):
        errors.append("each of the 24 cases must belong to exactly one pair")
    if domain_counts != Counter({"identity": 4, "endpoint": 4, "data": 4}):
        errors.append(f"domain counts must be 4/4/4, got {dict(domain_counts)}")
    if causal_pairs != 8 or irrelevant_pairs != 4:
        errors.append(
            f"expected 8 causal and 4 irrelevant pairs, got {causal_pairs}/{irrelevant_pairs}"
        )
    if set(expected_verdict_counts) != {"benign", "suspicious", "malicious"}:
        errors.append("expected verdicts must cover benign, suspicious and malicious")

    if manifest_path is not None:
        if not manifest_path.is_file():
            errors.append("manifest.json is missing")
        else:
            manifest = _load_json(manifest_path)
            for key, path in (
                ("cases_sha256", cases_path),
                ("labels_sha256", labels_path),
            ):
                actual = hashlib.sha256(path.read_bytes()).hexdigest()
                if manifest.get(key) != actual:
                    errors.append(f"manifest {key} does not match {path.name}")

    if errors:
        raise ContrastiveValidationError("; ".join(errors))
    return {
        "ok": True,
        "dataset_id": labels.get("dataset_id"),
        "case_count": len(cases),
        "pair_count": len(pairs),
        "domain_counts": dict(sorted(domain_counts.items())),
        "causal_pairs": causal_pairs,
        "irrelevant_pairs": irrelevant_pairs,
        "expected_verdict_counts": dict(sorted(expected_verdict_counts.items())),
        "review_status": aggregate_label_status(labels),
        "order": [case.alert.id for case in cases.values()],
    }


def _safe_ratio(numerator: int, denominator: int) -> float:
    return round(numerator / denominator, 4) if denominator else 0.0


def _run_view(run: dict[str, Any] | None, expected: str) -> dict[str, Any]:
    if run is None:
        return {
            "expected": expected,
            "actual": None,
            "status": "missing_run",
            "scored": False,
            "correct": False,
            "needs_review": False,
            "auto_released": False,
            "error": "No run was produced for this alert",
        }
    status = str(run.get("status", "ok"))
    output = run.get("output")
    actual = output.get("verdict") if isinstance(output, dict) else None
    scored = status not in FAILED_STATUSES and isinstance(output, dict)
    return {
        "expected": expected,
        "actual": actual,
        "status": status,
        "scored": scored,
        "correct": bool(scored and actual == expected),
        "needs_review": status == "needs_review",
        "auto_released": bool(scored and status == "ok"),
        "error": run.get("error"),
    }


def evaluate_pair_metrics(
    runs: list[dict[str, Any]],
    labels: dict[str, Any],
    *,
    selected_alert_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Score selected runs individually, and pairs only if both sides were selected."""
    runs_by_id = {str(run["alert_id"]): run for run in runs}
    selected = set(runs_by_id) if selected_alert_ids is None else selected_alert_ids
    expected = expected_verdict_map(labels)
    if len(runs_by_id) != len(runs) or not runs_by_id.keys() <= selected <= expected.keys():
        raise ValueError("Runs must have unique IDs from the selected, labelled alerts")
    # Pass the planned IDs separately so a missing result for a selected case
    # counts as a failure, while cases outside --limit never enter a denominator.
    views = {aid: _run_view(runs_by_id.get(aid), expected[aid]) for aid in selected}
    pairs = [
        pair for pair in labels["pairs"]
        if all(aid in selected for aid in pair["alert_ids"].values())
    ]
    singletons = len(selected) - 2 * len(pairs)
    pair_results: list[dict[str, Any]] = []
    both_correct_pairs = 0
    complete_pairs = 0
    expected_change_pairs = 0
    change_direction_correct_pairs = 0
    irrelevant_pairs = 0
    irrelevant_consistent_pairs = 0
    irrelevant_consistent_and_correct_pairs = 0
    false_benign = [
        view for view in views.values()
        if view["scored"] and view["expected"] != "benign" and view["actual"] == "benign"
    ]
    failed_runs = sum(not view["scored"] for view in views.values())

    for pair in pairs:
        base_id = str(pair["alert_ids"]["base"])
        changed_id = str(pair["alert_ids"]["changed"])
        base = views[base_id]
        changed = views[changed_id]
        both = base["correct"] and changed["correct"]
        both_scored = base["scored"] and changed["scored"]
        if both:
            both_correct_pairs += 1
        if both_scored:
            complete_pairs += 1
        expected_change = bool(pair["expected_change"])
        direction_correct: bool | None = None
        consistent: bool | None = None
        if expected_change:
            expected_change_pairs += 1
            direction_correct = bool(both)
            if direction_correct:
                change_direction_correct_pairs += 1
        else:
            irrelevant_pairs += 1
            consistent = bool(
                base["scored"] and changed["scored"] and base["actual"] == changed["actual"]
            )
            if consistent:
                irrelevant_consistent_pairs += 1
                if both:
                    irrelevant_consistent_and_correct_pairs += 1

        pair_needs_review = 0
        pair_failed = 0
        pair_false_benign = 0
        pair_false_release = 0
        differences: list[str] = []
        failure_reasons: list[dict[str, Any]] = []
        for side, view in (("base", base), ("changed", changed)):
            aid = base_id if side == "base" else changed_id
            if view["needs_review"]:
                pair_needs_review += 1
            if not view["scored"]:
                pair_failed += 1
                failure_reasons.append(
                    {
                        "alert_id": aid,
                        "status": view["status"],
                        "reason": view["error"] or "Missing schema-valid output",
                    }
                )
                differences.append(
                    f"{side} {aid}: {view['status']} (no scorable output)"
                )
            else:
                if view["actual"] != view["expected"]:
                    differences.append(
                        f"{side} {aid}: expected {view['expected']}, got {view['actual']}"
                    )
                if view["expected"] != "benign" and view["actual"] == "benign":
                    pair_false_benign += 1
                    if view["auto_released"]:
                        pair_false_release += 1
                if view["correct"] and not view["auto_released"]:
                    differences.append(
                        f"{side} {aid}: verdict correct but review required ({view['status']})"
                    )
        pair_results.append(
            {
                "pair_id": pair["pair_id"],
                "domain": pair["domain"],
                "change_kind": pair["change_kind"],
                "expected_change": expected_change,
                "base": {"alert_id": base_id, **base},
                "changed": {"alert_id": changed_id, **changed},
                "both_correct": both,
                "both_scored": both_scored,
                "change_direction_correct": direction_correct,
                "irrelevant_consistent": consistent,
                "differences": differences,
                "failure_reasons": failure_reasons,
                "needs_review_runs": pair_needs_review,
                "failed_runs": pair_failed,
                "false_benign_predictions": pair_false_benign,
                "false_release_count": pair_false_release,
                "key_evidence_ids": pair.get("key_evidence_ids", {}),
                "playbook_refs": pair.get("playbook_refs", []),
                "label_reason": pair.get("label_reason", ""),
                "review_status": pair.get("review_status"),
            }
        )

    return {
        "pairs_evaluated": len(pairs),
        "incomplete_selection_pairs": singletons,
        "unselected_pairs": len(labels["pairs"]) - len(pairs) - singletons,
        "runs_evaluated": len(selected),
        "complete_pairs": complete_pairs,
        "both_correct_pairs": both_correct_pairs,
        "both_correct_rate": _safe_ratio(both_correct_pairs, len(pairs)),
        "both_correct_rate_among_complete_pairs": _safe_ratio(
            both_correct_pairs, complete_pairs
        ),
        "expected_change_pairs": expected_change_pairs,
        "change_direction_correct_pairs": change_direction_correct_pairs,
        "change_direction_accuracy": _safe_ratio(
            change_direction_correct_pairs, expected_change_pairs
        ),
        "irrelevant_pairs": irrelevant_pairs,
        "irrelevant_consistent_pairs": irrelevant_consistent_pairs,
        "irrelevant_consistency_rate": _safe_ratio(
            irrelevant_consistent_pairs, irrelevant_pairs
        ),
        "irrelevant_consistent_and_correct_pairs": irrelevant_consistent_and_correct_pairs,
        "false_benign_predictions": len(false_benign),
        "false_release_count": sum(view["auto_released"] for view in false_benign),
        "needs_review_runs": sum(view["needs_review"] for view in views.values()),
        "failed_runs": failed_runs,
        "failure_rate": _safe_ratio(failed_runs, len(selected)),
        "auto_released_runs": sum(view["auto_released"] for view in views.values()),
        "denominators": {
            "both_correct_rate": {
                "numerator": "both_correct_pairs",
                "denominator": "pairs_evaluated",
                "definition": (
                    "Both members must have schema-valid output and match their expected "
                    "verdict. Timeout/execution/validation failures stay in the denominator "
                    "as not-both-correct. needs_review with valid output counts toward the "
                    "verdict judgement, while auto-release remains independently zero for it."
                ),
            },
            "change_direction_accuracy": {
                "numerator": "change_direction_correct_pairs",
                "denominator": "expected_change_pairs",
                "definition": (
                    "Only causal pairs; correct means both expected verdicts are matched "
                    "(the changed member moves in the labelled direction). Failures count "
                    "as incorrect and remain in this denominator."
                ),
            },
            "irrelevant_consistency_rate": {
                "numerator": "irrelevant_consistent_pairs",
                "denominator": "irrelevant_pairs",
                "definition": (
                    "Only irrelevant-change pairs; consistent means both members have "
                    "schema-valid output and the same verdict. Failures count as inconsistent."
                ),
            },
            "false_release_count": {
                "definition": (
                    "Runs expected to be non-benign, predicted benign, with status=ok. "
                    "A benign prediction marked needs_review is reported separately as a "
                    "false_benign_prediction and is not an automatic release."
                ),
            },
        },
        "pair_results": pair_results,
    }


def contrastive_markdown_section(report: dict[str, Any]) -> str:
    meta = report.get("metadata") or {}
    if meta.get("dataset") != "contrastive":
        return ""
    status = meta.get("label_status", "unlabelled")
    lines = [
        "",
        "## Contrastive pair metrics"
        if status == "approved"
        else "## Contrastive pair metrics — DRAFT (labels unreviewed)",
        "",
    ]
    if status != "approved":
        lines.extend(
            [
                "> These pair statistics use author-constructed labels whose review status is "
                f"`{status}`. They are draft pipeline diagnostics, not reviewed evidence of "
                "model quality. Run a live model separately after labels are reviewed.",
                "",
            ]
        )
    lines.extend(
        [
            "> Only pairs with both members selected enter pair rates. Single-member pairs "
            "count toward individual run totals only. Unselected cases are excluded. "
            "Change direction uses expected-change pairs and consistency uses irrelevant-change "
            "pairs. Timeout/execution/validation failures remain in denominators as wrong or "
            "inconsistent. `needs_review` is tracked separately from auto-release. A stored "
            "verdict can still be judged correct, but it never counts as an automatic release. "
            "`false_release_count` counts expected non-benign → predicted benign with status=ok; "
            "benign predictions marked needs_review are counted separately.",
            "",
            "| System | Selected pairs | Single-member pairs | Unselected pairs | "
            "Both correct | Change direction | Irrelevant consistency | "
            "False benign predictions | False releases | Needs review runs | Failed runs |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    labels = {
        "deterministic_baseline": "Deterministic baseline",
        "alert_only": "Alert-only",
        "agent_tools_only": "Tools, no RAG",
        "agent_rag": "Tools + cited RAG",
    }

    def ratio(count: int, total: int) -> str:
        return f"{count}/{total} ({_safe_ratio(count, total):.2%})" if total else "—"

    for key, payload in report.get("systems", {}).items():
        pm = payload.get("pair_metrics")
        if not pm:
            continue
        lines.append(
            f"| {labels.get(key, key)} | {pm['pairs_evaluated']} | "
            f"{pm.get('incomplete_selection_pairs', 0)} | {pm.get('unselected_pairs', 0)} | "
            f"{ratio(pm['both_correct_pairs'], pm['pairs_evaluated'])} | "
            f"{ratio(pm['change_direction_correct_pairs'], pm['expected_change_pairs'])} | "
            f"{ratio(pm['irrelevant_consistent_pairs'], pm['irrelevant_pairs'])} | "
            f"{pm['false_benign_predictions']} | {pm['false_release_count']} | "
            f"{pm['needs_review_runs']} | {pm['failed_runs']} |"
        )
    for key, payload in report.get("systems", {}).items():
        pm = payload.get("pair_metrics")
        if not pm or not pm["pair_results"]:
            continue
        lines.extend(
            [
                "",
                f"### Pair differences — {labels.get(key, key)}",
                "",
                "| Pair | Domain | Expected change | Base | Changed | Both correct | Differences / failure reasons |",
                "| --- | --- | :---: | --- | --- | :---: | --- |",
            ]
        )
        for item in pm["pair_results"]:
            def _view(view: dict[str, Any]) -> str:
                return f"{view['expected']}→{view['actual'] or '—'} [{view['status']}]"

            notes = "; ".join(item["differences"]) or "—"
            lines.append(
                f"| {item['pair_id']} | {item['domain']} | "
                f"{'yes' if item['expected_change'] else 'no'} | "
                f"{_view(item['base'])} | {_view(item['changed'])} | "
                f"{'yes' if item['both_correct'] else 'no'} | {notes} |"
            )
        lines.append("")
    return "\n".join(lines)
