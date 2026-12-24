from __future__ import annotations

from collections import Counter
from copy import deepcopy
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, Literal

from .agent import (
    InvestigationAgent,
    evaluate_contract,
    required_tools_for,
    validate_citations,
)
from .contrastive import (
    CONTRASTIVE_CASES_PATH,
    aggregate_label_status,
    contrastive_markdown_section,
    evaluate_pair_metrics,
    expected_verdict_map,
    labels_by_alert,
    load_contrastive_labels,
    validate_contrastive_dataset,
)
from .facts import audit_case_facts
from .models import _decide, _risk_score
from .repository import CaseRepository
from .schemas import (
    FAILED_STATUSES,
    AgentRunResult,
    CitationValidation,
    GroundTruth,
    InvestigationCheck,
    TriageOutput,
)
from .tools import evidence_ids_for_case


def collect_case_signals(case) -> list[str]:
    signals: list[str] = []
    for event in case.events:
        signals.extend(str(item) for item in event.details.get("signals", []))
    if case.asset:
        signals.extend(case.asset.signals)
    if case.user_context and case.user_context.privileged:
        signals.append("sensitive_asset")
    if any(item.reputation == "malicious" for item in case.intel):
        signals.append("malicious_ioc")
    return list(dict.fromkeys(signals))


def deterministic_baseline(case) -> AgentRunResult:
    signals = collect_case_signals(case)
    fact_audit = audit_case_facts(case, signals)
    verdict = _decide(signals, fact_audit)
    score = _risk_score(case.alert.severity, signals, fact_audit)
    evidence_ids = evidence_ids_for_case(case)
    summary = "确定性规则根据结构化遥测信号完成分诊。"
    if fact_audit.blocks_benign and verdict == "suspicious":
        summary += " 结构化事实核查：" + fact_audit.summary()
    output = TriageOutput(
        verdict=verdict,  # type: ignore[arg-type]
        confidence=0.92 if verdict != "suspicious" else 0.7,
        risk_score=score,
        summary=summary,
        evidence_ids=evidence_ids,
        citation_ids=[],
        recommended_actions=["按规则输出进入人工复核"],
        telemetry_gaps=["确定性基线不检索知识库"],
    )
    return AgentRunResult(
        alert_id=case.alert.id,
        provider="offline",
        model="deterministic-baseline",
        use_rag=False,
        status="ok",
        output=output,
        available_evidence_ids=evidence_ids,
        citation_validation=CitationValidation(valid_evidence_ids=evidence_ids),
        checks=InvestigationCheck(
            evidence_linked=bool(evidence_ids),
            fact_status=fact_audit.status,
            fact_conflicts=[item.message for item in fact_audit.conflicts],
            fact_gaps=[item.message for item in fact_audit.gaps],
            conflict_evidence_ids=fact_audit.conflict_evidence_ids,
            required_tools=[],
            executed_tools=[],
        ),
    )


def _safe_ratio(numerator: int, denominator: int) -> float:
    return round(numerator / denominator, 4) if denominator else 0.0


def _is_scored(run: dict[str, Any]) -> bool:
    return run.get("status", "ok") not in FAILED_STATUSES and run.get("output") is not None


def summarize_runs(
    runs: list[dict[str, Any]],
    cases_by_id: dict[str, Any],
) -> dict[str, Any]:
    total = len(runs)
    scored = [run for run in runs if _is_scored(run)]
    failed = total - len(scored)

    exact_matches = 0
    malicious_tp = 0
    malicious_fp = 0
    malicious_fn = 0
    escalation_tp = 0
    escalation_fn = 0
    citation_runs = 0
    valid_citations = 0
    total_citations = 0
    evidence_runs = 0
    verdict_correct_runs = 0
    claimed_evidence_runs = 0
    claimed_evidence_id_runs = 0
    claimed_citation_id_runs = 0
    with_valid_evidence_runs = 0
    with_valid_evidence_id_runs = 0
    with_valid_citation_id_runs = 0
    with_invalid_evidence_runs = 0
    with_invalid_evidence_id_runs = 0
    with_invalid_citation_id_runs = 0
    tool_counts: list[int] = []
    latencies: list[float] = []
    confusion: Counter[tuple[str, str]] = Counter()
    status_counts: Counter[str] = Counter()

    for run in runs:
        status = run.get("status", "ok")
        status_counts[status] += 1

    # Overall metrics count every case: a failed run is a wrong answer.
    for run in runs:
        expected = cases_by_id[run["alert_id"]].ground_truth.verdict
        if not _is_scored(run):
            if expected == "malicious":
                malicious_fn += 1
            if expected in {"malicious", "suspicious"}:
                escalation_fn += 1
            confusion[(expected, "FAILED")] += 1
            continue

        predicted = run["output"]["verdict"]
        confusion[(expected, predicted)] += 1
        exact_matches += int(expected == predicted)
        verdict_correct_runs += int(expected == predicted)
        malicious_tp += int(expected == "malicious" and predicted == "malicious")
        malicious_fp += int(expected != "malicious" and predicted == "malicious")
        malicious_fn += int(expected == "malicious" and predicted != "malicious")
        escalation_tp += int(
            expected in {"malicious", "suspicious"}
            and predicted in {"malicious", "suspicious"}
        )
        escalation_fn += int(
            expected in {"malicious", "suspicious"} and predicted == "benign"
        )

        citations = run["output"]["citation_ids"]
        evidence_ids = run["output"].get("evidence_ids", [])
        validation = run.get("citation_validation") or {}
        valid_evidence_ids = validation.get("valid_evidence_ids") or []
        invalid_evidence_ids = validation.get("invalid_evidence_ids") or []
        valid_citation_ids = validation.get("valid_citation_ids") or []
        invalid_citation_ids = validation.get("invalid_citation_ids") or []
        claimed_evidence_id_runs += int(bool(evidence_ids))
        claimed_citation_id_runs += int(bool(citations))
        claimed_evidence_runs += int(bool(evidence_ids or citations))
        with_valid_evidence_id_runs += int(bool(valid_evidence_ids))
        with_valid_citation_id_runs += int(bool(valid_citation_ids))
        with_valid_evidence_runs += int(
            bool(valid_evidence_ids or valid_citation_ids)
        )
        with_invalid_evidence_id_runs += int(bool(invalid_evidence_ids))
        with_invalid_citation_id_runs += int(bool(invalid_citation_ids))
        with_invalid_evidence_runs += int(
            bool(invalid_evidence_ids or invalid_citation_ids)
        )
        total_citations += len(citations)
        valid_citations += len(valid_citation_ids)
        citation_runs += int(bool(citations))
        evidence_runs += int(bool(evidence_ids))
        tool_counts.append(len(run.get("tool_calls", [])))
        latencies.append(float(run.get("latency_ms", 0)))

    needs_review_runs = sum(
        1 for run in runs if run.get("status") == "needs_review"
    )
    automatic_passed_runs = sum(
        1
        for run in runs
        if run.get("status", "ok") == "ok" and _is_scored(run)
    )
    return {
        "cases": total,
        "scored_runs": len(scored),
        "successful_runs": len(scored),
        "failures": failed,
        "failure_rate": _safe_ratio(failed, total),
        "needs_review_runs": needs_review_runs,
        "automatic_passed_runs": automatic_passed_runs,
        "automatic_pass_rate": _safe_ratio(automatic_passed_runs, total),
        "overall_accuracy": _safe_ratio(exact_matches, total),
        "conditional_accuracy": _safe_ratio(exact_matches, len(scored)),
        "verdict_accuracy": _safe_ratio(exact_matches, total),
        "verdict_correct_runs": verdict_correct_runs,
        "malicious_precision": _safe_ratio(
            malicious_tp, malicious_tp + malicious_fp
        ),
        "malicious_recall": _safe_ratio(
            malicious_tp, malicious_tp + malicious_fn
        ),
        "high_risk_escalation_recall": _safe_ratio(
            escalation_tp, escalation_tp + escalation_fn
        ),
        "citation_coverage": _safe_ratio(citation_runs, total),
        "citation_validity": _safe_ratio(valid_citations, total_citations),
        "evidence_coverage": _safe_ratio(evidence_runs, total),
        "claimed_evidence_runs": claimed_evidence_runs,
        "claimed_evidence_id_runs": claimed_evidence_id_runs,
        "claimed_citation_id_runs": claimed_citation_id_runs,
        "with_valid_evidence_runs": with_valid_evidence_runs,
        "with_valid_evidence_id_runs": with_valid_evidence_id_runs,
        "with_valid_citation_id_runs": with_valid_citation_id_runs,
        "with_invalid_evidence_runs": with_invalid_evidence_runs,
        "with_invalid_evidence_id_runs": with_invalid_evidence_id_runs,
        "with_invalid_citation_id_runs": with_invalid_citation_id_runs,
        "average_tool_calls": (
            round(sum(tool_counts) / len(tool_counts), 2) if tool_counts else 0.0
        ),
        "average_latency_ms": (
            round(sum(latencies) / len(latencies), 2) if latencies else 0.0
        ),
        "status_counts": dict(sorted(status_counts.items())),
        "confusion": {
            f"{expected}->{predicted}": count
            for (expected, predicted), count in sorted(confusion.items())
        },
    }


def _run_once(
    *,
    case,
    runner,
    group: str,
    provider: Literal["offline", "live"],
    use_rag: bool,
) -> dict[str, Any]:
    try:
        result = runner()
    except Exception as error:  # configuration or unexpected infrastructure error
        return {
            "alert_id": case.alert.id,
            "expected_verdict": case.ground_truth.verdict,
            "provider": provider,
            "model": "unavailable",
            "use_rag": use_rag,
            "status": "execution_failed",
            "output": None,
            "tool_calls": [],
            "tool_messages": [],
            "available_evidence_ids": [],
            "available_citation_ids": [],
            "citation_validation": {
                "valid_evidence_ids": [],
                "invalid_evidence_ids": [],
                "valid_citation_ids": [],
                "invalid_citation_ids": [],
            },
            "checks": None,
            "latency_ms": 0,
            "error": str(error),
        }

    data = result.model_dump(mode="json")
    data["expected_verdict"] = case.ground_truth.verdict
    return data


def run_comparison(
    *,
    provider: Literal["offline", "live"] = "offline",
    limit: int | None = None,
    use_rag: bool = True,
    dataset: Literal["legacy", "contrastive"] = "legacy",
    full: bool = False,
) -> dict[str, Any]:
    if full and limit is not None:
        raise ValueError("Use either full=True or an explicit limit, not both")
    labels_payload: dict[str, Any] | None = None
    dataset_summary: dict[str, Any] | None = None
    if dataset == "legacy":
        agent = InvestigationAgent()
        available_cases = agent.repository.list()
        if full:
            cases = available_cases
        else:
            effective_limit = 12 if limit is None else limit
            if effective_limit < 1:
                raise ValueError("limit must be at least 1")
            cases = available_cases[:effective_limit]
        label_status = "legacy_benchmark_labels"
        metrics_are_draft = False
        dataset_id = "legacy-benchmark-v1"
        dataset_label_notice = "Legacy benchmark with existing ground_truth labels."
    elif dataset == "contrastive":
        dataset_summary = validate_contrastive_dataset()
        labels_payload = load_contrastive_labels()
        expected_map = expected_verdict_map(labels_payload)
        pair_map = labels_by_alert(labels_payload)
        agent = InvestigationAgent(
            repository=CaseRepository(
                CONTRASTIVE_CASES_PATH, require_labels=False
            )
        )
        available_cases = agent.repository.list()
        if full:
            selected = available_cases
        elif limit is not None:
            if limit < 1 or limit > len(available_cases):
                raise ValueError(
                    f"limit must be between 1 and {len(available_cases)} for contrastive"
                )
            selected = available_cases[:limit]
        else:
            raise ValueError(
                "dataset=contrastive requires full=True or an explicit limit; "
                "refusing the legacy 12-case default"
            )
        cases = []
        for raw_case in selected:
            alert_id = raw_case.alert.id
            pair = pair_map[alert_id]
            cases.append(
                raw_case.model_copy(
                    update={
                        "ground_truth": GroundTruth(
                            verdict=expected_map[alert_id],
                            reason=str(pair.get("label_reason") or ""),
                        )
                    }
                )
            )
        label_status = aggregate_label_status(labels_payload)
        metrics_are_draft = label_status != "approved"
        dataset_id = str(labels_payload.get("dataset_id") or "contrastive")
        dataset_label_notice = str(labels_payload.get("label_note") or "")
    else:
        raise ValueError("dataset must be legacy or contrastive")
    cases_by_id = {case.alert.id: case for case in cases}
    run_groups: dict[str, list[dict[str, Any]]] = {
        "deterministic_baseline": [],
        "alert_only": [],
        "agent_tools_only": [],
        "agent_rag": [],
    }

    for case in cases:
        baseline = deterministic_baseline(case)
        baseline_run = baseline.model_dump(mode="json")
        baseline_run["expected_verdict"] = case.ground_truth.verdict
        run_groups["deterministic_baseline"].append(baseline_run)

        run_groups["alert_only"].append(
            _run_once(
                case=case,
                runner=lambda case_id=case.alert.id: agent.run_alert_only(
                    case_id, provider=provider
                ),
                group="alert_only",
                provider=provider,
                use_rag=False,
            )
        )

        if use_rag:
            run_groups["agent_tools_only"].append(
                _run_once(
                    case=case,
                    runner=lambda case_id=case.alert.id: agent.run(
                        case_id, provider=provider, use_rag=False
                    ),
                    group="agent_tools_only",
                    provider=provider,
                    use_rag=False,
                )
            )
            run_groups["agent_rag"].append(
                _run_once(
                    case=case,
                    runner=lambda case_id=case.alert.id: agent.run(
                        case_id, provider=provider, use_rag=True
                    ),
                    group="agent_rag",
                    provider=provider,
                    use_rag=True,
                )
            )
        else:
            run_groups["agent_tools_only"].append(
                _run_once(
                    case=case,
                    runner=lambda case_id=case.alert.id: agent.run(
                        case_id, provider=provider, use_rag=False
                    ),
                    group="agent_tools_only",
                    provider=provider,
                    use_rag=False,
                )
            )

    active_groups = {
        name: runs for name, runs in run_groups.items() if runs
    }
    systems = {
        name: {
            "metrics": summarize_runs(runs, cases_by_id),
            "runs": runs,
        }
        for name, runs in active_groups.items()
    }
    report = {
        "metadata": {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "provider": provider,
            "use_rag": use_rag,
            "case_count": len(cases),
            "systems": list(active_groups),
            "required_tools": list(required_tools_for(use_rag)),
            "evaluation_kind": (
                "offline_pipeline_validation"
                if provider == "offline"
                else "live_model_evaluation"
            ),
            "dataset": dataset,
            "dataset_id": dataset_id,
            "label_status": label_status,
            "metrics_are_draft": metrics_are_draft,
            "dataset_label_notice": dataset_label_notice,
            "selection_is_full": len(cases) == len(available_cases),
            "available_case_count": len(available_cases),
            "dataset_validation": dataset_summary,
            "metric_definition": (
                "overall_accuracy counts failed runs as wrong answers; "
                "conditional_accuracy only counts runs with a schema-valid output. "
                "Claimed, valid and invalid evidence counts are reported independently "
                "from classification accuracy and automatic pass rate."
            ),
        },
        "systems": systems,
    }
    if dataset == "contrastive" and labels_payload is not None:
        for payload in systems.values():
            payload["pair_metrics"] = evaluate_pair_metrics(
                payload["runs"], labels_payload, selected_alert_ids=set(cases_by_id)
            )
    return report


def comparison_markdown(report: dict[str, Any]) -> str:
    meta = report["metadata"]
    lines = [
        "# TracePilot Evaluation Report",
        "",
        f"- Generated: {meta['generated_at']}",
        f"- Provider: `{meta['provider']}`",
        f"- Evaluation kind: `{meta['evaluation_kind']}`",
        f"- Cases: {meta['case_count']}",
        f"- RAG enabled: {meta['use_rag']}",
        "",
        "> Accuracy counts every case. A failed run (timeout, tool failure or "
        "schema-invalid output) is a wrong answer for overall accuracy and is "
        "excluded only from conditional accuracy.",
        "",
    ]
    if meta.get("dataset") == "contrastive":
        lines.extend(
            [
                f"- Dataset: `{meta.get('dataset_id')}`",
                f"- Labels: `{meta.get('label_status')}`",
                f"- Full selection: {meta.get('selection_is_full')} "
                f"({meta['case_count']}/{meta.get('available_case_count')} cases)",
                "",
            ]
        )
        if meta.get("metrics_are_draft"):
            lines.extend(
                [
                    "> DRAFT: pair labels are unreviewed. These numbers validate the "
                    "evaluation wiring only and must not be presented as reviewed "
                    "model quality or as a live-model result.",
                    "",
                ]
            )
    if meta["provider"] == "offline":
        lines.extend(
            [
                "> This is an offline pipeline validation using a deterministic "
                "LangChain-compatible model. It validates tool wiring, citation "
                "validation and evaluation plumbing. It is not evidence of live "
                "LLM quality.",
                "",
            ]
        )

    labels = {
        "deterministic_baseline": "Deterministic baseline",
        "alert_only": "Alert-only",
        "agent_tools_only": "Tools, no RAG",
        "agent_rag": "Tools + cited RAG",
    }
    lines.extend(
        [
            "| System | Overall Acc | Conditional Acc | Failure Rate | "
            "Auto Pass Rate | Malicious Precision | Malicious Recall | "
            "High-risk Recall | Needs Review |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for key, label in labels.items():
        payload = report["systems"].get(key)
        if not payload:
            continue
        metrics = payload["metrics"]
        lines.append(
            "| {label} | {overall:.2%} | {conditional:.2%} | {failure:.2%} | "
            "{auto_pass:.2%} | {precision:.2%} | {recall:.2%} | "
            "{high_risk:.2%} | {needs_review}/{cases} |".format(
                label=label,
                overall=metrics["overall_accuracy"],
                conditional=metrics["conditional_accuracy"],
                failure=metrics["failure_rate"],
                auto_pass=metrics["automatic_pass_rate"],
                precision=metrics["malicious_precision"],
                recall=metrics["malicious_recall"],
                high_risk=metrics["high_risk_escalation_recall"],
                needs_review=metrics["needs_review_runs"],
                cases=metrics["cases"],
            )
        )

    lines.extend(
        [
            "",
            "Evidence declarations, citation validity and review state are reported "
            "separately from classification accuracy. `Claimed evidence` counts a "
            "non-empty evidence_ids OR citation_ids array; `With valid evidence` "
            "requires at least one valid ID of either kind; `With invalid IDs` counts "
            "any ID not present in the matching tool result.",
            "",
            "| System | Claimed Evidence | With Valid Evidence | With Invalid IDs | "
            "Failures | Needs Review | Citation Coverage | Citation Validity | "
            "Avg Tools | Avg Latency ms |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for key, label in labels.items():
        payload = report["systems"].get(key)
        if not payload:
            continue
        metrics = payload["metrics"]
        lines.append(
            "| {label} | {claimed}/{cases} | {valid}/{cases} | {invalid}/{cases} | "
            "{failures} | {needs_review} | {citation_coverage:.2%} | "
            "{citation_validity:.2%} | {tools:.2f} | {latency:.2f} |".format(
                label=label,
                claimed=metrics["claimed_evidence_runs"],
                valid=metrics["with_valid_evidence_runs"],
                invalid=metrics["with_invalid_evidence_runs"],
                failures=metrics["failures"],
                needs_review=metrics["needs_review_runs"],
                cases=metrics["cases"],
                citation_coverage=metrics["citation_coverage"],
                citation_validity=metrics["citation_validity"],
                tools=metrics["average_tool_calls"],
                latency=metrics["average_latency_ms"],
            )
        )

    lines.extend(["", "## Per-case outcomes", ""])
    for key, label in labels.items():
        payload = report["systems"].get(key)
        if not payload:
            continue
        lines.extend(
            [
                f"### {label}",
                "",
                "| Alert | Expected | Predicted | Status | Evidence | Citations | Issues | Error |",
                "| --- | --- | --- | --- | ---: | ---: | --- | --- |",
            ]
        )
        for run in payload["runs"]:
            expected = run["expected_verdict"]
            output = run.get("output") or {}
            checks = run.get("checks") or {}
            issues = ", ".join(checks.get("issues", [])) if checks else ""
            lines.append(
                f"| {run['alert_id']} | {expected} | "
                f"{output.get('verdict', '—')} | {run.get('status', 'ok')} | "
                f"{len(output.get('evidence_ids', []))} | "
                f"{len(output.get('citation_ids', []))} | {issues} | "
                f"{run.get('error') or ''} |"
            )
        lines.append("")
    contrastive_section = contrastive_markdown_section(report)
    if contrastive_section:
        lines.append(contrastive_section)
    return "\n".join(lines)


def recompute_alert_only_report(report: dict[str, Any]) -> dict[str, Any]:
    """Revalidate saved alert-only outputs without calling a model.

    Verdicts and IDs are retained verbatim. Only validation, mode-specific
    contract checks, derived status and metrics are recomputed in a separate
    report so the original historical experiment remains untouched.
    """
    source_meta = report.get("metadata") or {}
    source_system = (report.get("systems") or {}).get("alert_only")
    if not isinstance(source_system, dict):
        raise ValueError("Source report does not contain an alert_only group")
    source_runs = source_system.get("runs")
    if not isinstance(source_runs, list):
        raise ValueError("Source alert_only group has no runs list")

    recomputed_runs: list[dict[str, Any]] = []
    cases_by_id: dict[str, Any] = {}
    for source_run in source_runs:
        run = deepcopy(source_run)
        alert_id = str(run["alert_id"])
        expected = run.get("expected_verdict")
        if expected not in {"malicious", "suspicious", "benign"}:
            raise ValueError(f"Missing expected_verdict for {alert_id}")
        cases_by_id[alert_id] = SimpleNamespace(
            ground_truth=SimpleNamespace(verdict=expected)
        )
        output_data = run.get("output")
        if output_data is None:
            if run.get("status") not in FAILED_STATUSES:
                run["status"] = "validation_failed"
            run["citation_validation"] = CitationValidation().model_dump()
            run["checks"] = None
            recomputed_runs.append(run)
            continue
        try:
            output = TriageOutput.model_validate(output_data)
        except ValueError as error:
            run["status"] = "validation_failed"
            run["error"] = f"Historical output failed schema validation: {error}"
            run["citation_validation"] = CitationValidation().model_dump()
            run["checks"] = None
            recomputed_runs.append(run)
            continue

        available_evidence_ids = [
            str(item) for item in (run.get("available_evidence_ids") or [])
        ]
        available_citation_ids = [
            str(item) for item in (run.get("available_citation_ids") or [])
        ]
        validation = validate_citations(
            output, available_evidence_ids, available_citation_ids
        )
        tool_calls = run.get("tool_calls") or []
        checks = evaluate_contract(
            output=output,
            tool_calls=tool_calls,
            validation=validation,
            required_tools=(),
            max_tool_calls=max(8, len(tool_calls)),
            available_tools=None,
            require_evidence=False,
            alert_only=True,
        )
        run["citation_validation"] = validation.model_dump(mode="json")
        run["checks"] = checks.model_dump(mode="json")
        run["status"] = "needs_review" if checks.issues else "ok"
        recomputed_runs.append(run)

    metrics = summarize_runs(recomputed_runs, cases_by_id)
    timestamp = datetime.now(timezone.utc).isoformat()
    return {
        "metadata": {
            "generated_at": timestamp,
            "recomputed_at": timestamp,
            "source_report_generated_at": source_meta.get("generated_at"),
            "source_provider": source_meta.get("provider"),
            "source_evaluation_kind": source_meta.get("evaluation_kind"),
            "source_case_count": source_meta.get("case_count", len(source_runs)),
            "evaluation_kind": (
                "historical_offline_audit_not_new_model_experiment"
            ),
            "audit_mode": "offline_revalidation_from_saved_output",
            "provider": "offline_recompute",
            "use_rag": False,
            "case_count": len(recomputed_runs),
            "systems": ["alert_only"],
            "metric_definition": (
                "All fractions use all source alert_only cases as denominator. "
                "Failures are counted as wrong answers, needs-review is separate "
                "from automatic pass, and evidence claims are measured against "
                "the tool IDs actually available to alert-only (none)."
            ),
            "notice": (
                "Derived offline audit of saved historical outputs. No model was "
                "called, no new output was generated, and the original report was "
                "not modified; this is not a new model experiment."
            ),
        },
        "systems": {"alert_only": {"metrics": metrics, "runs": recomputed_runs}},
    }


def alert_only_recompute_markdown(report: dict[str, Any]) -> str:
    meta = report["metadata"]
    payload = report["systems"]["alert_only"]
    metrics = payload["metrics"]
    total = metrics["cases"]
    lines = [
        "# TracePilot Alert-only 历史离线重算",
        "",
        f"- 重算时间：{meta['recomputed_at']}",
        f"- 源报告生成时间：{meta.get('source_report_generated_at') or '—'}",
        f"- 源评测类型：`{meta.get('source_evaluation_kind') or '—'}`（源 provider：`{meta.get('source_provider') or '—'}`）",
        f"- 本报告类型：`{meta['evaluation_kind']}`",
        "",
        "> 这是对历史 live 报告的 alert_only 组**已保存输出**进行的离线契约重算。"
        "没有调用模型、没有生成新答案、没有改写原报告；它**不是一次新的模型实验**。"
        ">",
        "> Offline audit of saved outputs; no model calls, no new outputs, not a new model experiment.",
        "",
        "## 关键统计（分母均为全部源案例）",
        "",
        f"- 判对：**{metrics['verdict_correct_runs']}/{total}**（{metrics['verdict_accuracy']:.2%}）",
        f"- 声称有证据（evidence_ids 或 citation_ids 非空）：**{metrics['claimed_evidence_runs']}/{total}**",
        f"- 至少一项有效证据 ID：**{metrics['with_valid_evidence_runs']}/{total}**",
        f"- 含非法证据 ID：**{metrics['with_invalid_evidence_runs']}/{total}**",
        f"- 需人工复核：**{metrics['needs_review_runs']}/{total}**",
        f"- 执行/校验失败：**{metrics['failures']}/{total}**；失败率 {metrics['failure_rate']:.2%}",
        f"- 自动通过：**{metrics['automatic_passed_runs']}/{total}**（{metrics['automatic_pass_rate']:.2%}）",
        "",
        "分类指标仍以全部 12 条为分母；需复核和失败不从总体分母消失。",
        "",
        "| Alert | Expected | Predicted | Correct | Claimed IDs | Valid IDs | Invalid IDs | Recomputed status | Issues |",
        "| --- | --- | --- | :---: | :---: | :---: | :---: | --- | --- |",
    ]
    for run in payload["runs"]:
        output = run.get("output") or {}
        validation = run.get("citation_validation") or {}
        checks = run.get("checks") or {}
        evidence_ids = output.get("evidence_ids", [])
        citation_ids = output.get("citation_ids", [])
        claimed = bool(evidence_ids or citation_ids)
        valid = bool(
            validation.get("valid_evidence_ids")
            or validation.get("valid_citation_ids")
        )
        invalid = bool(
            validation.get("invalid_evidence_ids")
            or validation.get("invalid_citation_ids")
        )
        correct = output.get("verdict") == run.get("expected_verdict")
        lines.append(
            f"| {run['alert_id']} | {run.get('expected_verdict')} | "
            f"{output.get('verdict', '—')} | {'是' if correct else '否'} | "
            f"{'是' if claimed else '否'} | {'是' if valid else '否'} | "
            f"{'是' if invalid else '否'} | {run.get('status')} | "
            f"{', '.join(checks.get('issues', []))} |"
        )
    lines.append("")
    return "\n".join(lines)
