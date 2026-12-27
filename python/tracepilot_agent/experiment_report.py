"""Write and render the complete, offline-reviewable experiment artifacts."""

from __future__ import annotations

import csv
from collections import Counter
from datetime import datetime, timezone
import hashlib
import html
import json
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from .experiment_config import ExperimentConfig
from .experiment_data import DatasetBundle
from .experiment_metrics import compute_metrics
from .usage_accounting import PricingTable, summarize_usage


REQUIRED_ARTIFACTS = (
    "config.json",
    "manifest.json",
    "results.json",
    "metrics.json",
    "cases.csv",
    "failures.csv",
    "usage.json",
    "report.md",
    "report.html",
)
CASE_COLUMNS = [
    "experiment_id",
    "task_id",
    "round",
    "batch_id",
    "model_alias",
    "group",
    "alert_id",
    "provider",
    "requested_model",
    "run_status",
    "agent_status",
    "predicted_verdict",
    "expected_verdict",
    "label_review_status",
    "label_is_formal",
    "scored_output",
    "correct_formal",
    "correct_preliminary",
    "auto_released",
    "evidence_ids",
    "citation_ids",
    "invalid_evidence_ids",
    "invalid_citation_ids",
    "needs_review",
    "repair_attempted",
    "fact_status",
    "checks_issues",
    "latency_ms",
    "request_count",
    "billing_status",
    "result_attempt",
    "error",
]
FAILURE_COLUMNS = [
    "experiment_id",
    "task_id",
    "round",
    "model_alias",
    "group",
    "alert_id",
    "failure_types",
    "run_status",
    "expected_verdict",
    "predicted_verdict",
    "label_review_status",
    "label_is_formal",
    "issues",
    "error",
    "evidence_ids",
    "citation_ids",
    "summary",
    "latency_ms",
    "request_count",
    "billing_status",
]
_BAD_RUN_STATUSES = frozenset(
    {
        "pending_verification",
        "schema_validation_failed",
        "model_call_failed",
        "execution_failed",
        "configuration_failed",
        "missing",
    }
)


def _json_list(value: Any) -> str:
    return json.dumps(value if isinstance(value, list) else [], ensure_ascii=False, separators=(",", ":"))


def _one_line(value: Any) -> str:
    return " ".join(str(value or "").split())


def _is_scored(result: Mapping[str, Any] | None) -> bool:
    return bool(
        result is not None
        and result.get("run_status") not in _BAD_RUN_STATUSES
        and isinstance(result.get("output"), dict)
    )


def _label_formal(record: Any | None) -> bool:
    return bool(
        record is not None
        and record.review_status == "approved"
        and record.human_confirmed
        and record.expected_verdict is not None
    )


def build_case_rows(
    *,
    config: ExperimentConfig,
    bundle: DatasetBundle,
    plan: Sequence[Any],
    latest_results: Sequence[Mapping[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    by_task = {str(row["task_id"]): row for row in latest_results}
    rows: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    for task in plan:
        result = by_task.get(task.task_id)
        record = bundle.annotation.get(task.alert_id)
        formal = _label_formal(record)
        expected = record.expected_verdict if record else None
        status = str(result.get("run_status")) if result else "missing"
        output = (result or {}).get("output") if result else None
        if not isinstance(output, dict):
            output = None
        scored = _is_scored(result)
        predicted = output.get("verdict") if output else None
        is_correct = bool(scored and expected is not None and predicted == expected)
        validation = (result or {}).get("citation_validation") or {}
        checks = (result or {}).get("checks") or {}
        issues = checks.get("issues") or []
        row = {
            "experiment_id": config.effective_experiment_id,
            "task_id": task.task_id,
            "round": task.round,
            "batch_id": f"round-{task.round}",
            "model_alias": task.model_alias,
            "group": task.group,
            "alert_id": task.alert_id,
            "provider": task.provider,
            "requested_model": task.requested_model,
            "run_status": status,
            "agent_status": (result or {}).get("agent_status") or "",
            "predicted_verdict": predicted or "",
            "expected_verdict": expected or "",
            "label_review_status": record.review_status if record else "pending",
            "label_is_formal": formal,
            "scored_output": scored,
            "correct_formal": bool(is_correct) if formal else "",
            "correct_preliminary": bool(is_correct) if expected is not None and not formal else "",
            "auto_released": bool(scored and status == "completed"),
            "evidence_ids": _json_list(output.get("evidence_ids") if output else []),
            "citation_ids": _json_list(output.get("citation_ids") if output else []),
            "invalid_evidence_ids": _json_list(validation.get("invalid_evidence_ids", [])),
            "invalid_citation_ids": _json_list(validation.get("invalid_citation_ids", [])),
            "needs_review": status == "needs_review",
            "repair_attempted": bool(checks.get("repair_attempted")) if result else "",
            "fact_status": checks.get("fact_status") if result else "",
            "checks_issues": _json_list(issues),
            "latency_ms": (result or {}).get("latency_ms")
            if (result or {}).get("latency_ms") is not None
            else "",
            "request_count": (result or {}).get("request_count", 0) if result else 0,
            "billing_status": (result or {}).get("billing_status", "not_applicable")
            if result
            else "not_applicable",
            "result_attempt": (result or {}).get("attempt", "") if result else "",
            "error": _one_line((result or {}).get("error")),
        }
        rows.append(row)
        failure_types: list[str] = []
        if result is None:
            failure_types.append("missing_result")
        elif status != "completed":
            failure_types.append(status)
        if expected is not None and scored and not is_correct:
            failure_types.append("wrong_verdict_formal" if formal else "wrong_verdict_preliminary")
        if failure_types:
            failures.append(
                {
                    "experiment_id": config.effective_experiment_id,
                    "task_id": task.task_id,
                    "round": task.round,
                    "model_alias": task.model_alias,
                    "group": task.group,
                    "alert_id": task.alert_id,
                    "failure_types": ";".join(failure_types),
                    "run_status": status,
                    "expected_verdict": expected or "",
                    "predicted_verdict": predicted or "",
                    "label_review_status": record.review_status if record else "pending",
                    "label_is_formal": formal,
                    "issues": _json_list(issues),
                    "error": _one_line((result or {}).get("error")),
                    "evidence_ids": row["evidence_ids"],
                    "citation_ids": row["citation_ids"],
                    "summary": _one_line(output.get("summary")) if output else "",
                    "latency_ms": row["latency_ms"],
                    "request_count": row["request_count"],
                    "billing_status": row["billing_status"],
                }
            )
    return rows, failures


def _write_csv(path: Path, columns: Sequence[str], rows: Sequence[Mapping[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(columns), extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({column: row.get(column, "") for column in columns})


def _write_json(path: Path, payload: Any) -> None:
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


def _ratio_text(value: float | None) -> str:
    return "不可用" if value is None else f"{value:.2%}"


def _num_text(value: Any, *, digits: int = 4) -> str:
    if value is None:
        return "不可用"
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    return str(value)


def _availability(obj: Any) -> Any:
    return obj.get("value") if isinstance(obj, Mapping) else obj


def _mode_context(
    config: ExperimentConfig, requests: Sequence[Mapping[str, Any]]
) -> dict[str, Any]:
    counts = Counter(str(item.get("provider") or "unknown") for item in requests)
    live_configured = any(spec.provider == "live" for spec in config.models)
    live_count = counts.get("live", 0)
    simulated_count = counts.get("simulated", 0)
    offline_count = counts.get("offline", 0)
    has_live = live_configured or live_count > 0
    if has_live:
        scope_statement = (
            f"本次实验包含 provider=live 的配置（请求台账中 live={live_count} 次）。"
            "调用可能经过真实供应商或本地模拟端点，不能仅凭项目产物确认对外网络或付费状态；"
            "本报告不声称只来自离线/模拟执行，无法确认的计费保持未知。"
        )
        limitation = (
            "- 本次包含 live 配置的调用尝试（可能由本地模拟传输完成）；"
            "不能写成离线或模拟成绩，也不能在没有供应商证据时确认付费、最终结算或线上模型质量。"
        )
    else:
        scope_statement = "本报告只来自离线/模拟执行，不包含付费在线模型调用。"
        limitation = (
            "- 本次结果来自离线或模拟执行；离线确定性模型与 simulated 模型的结果不是实际 LLM 质量证据。"
        )
    return {
        "provider_counts": dict(sorted(counts.items())),
        "live_configured": live_configured,
        "live_request_count": live_count,
        "simulated_request_count": simulated_count,
        "offline_request_count": offline_count,
        "has_live": has_live,
        "scope_statement": scope_statement,
        "limitation": limitation,
        "paid_api_calls_made": "unknown" if has_live else False,
    }


def _build_sections(
    *,
    config: ExperimentConfig,
    bundle: DatasetBundle,
    plan: Sequence[Any],
    latest_results: Sequence[Mapping[str, Any]],
    requests: Sequence[Mapping[str, Any]],
    usage: Mapping[str, Any],
    metrics: Mapping[str, Any],
    runtime_lock: Mapping[str, Any],
    environment: Mapping[str, Any],
    run_summary: Mapping[str, Any],
    failures: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    systems = list(metrics["systems"])
    label_status = metrics["label_status"]
    mode_context = _mode_context(config, requests)
    sections: list[dict[str, Any]] = []
    configs_text = "; ".join(
        f"{spec.resolved_alias} [{spec.provider}/{spec.model}, temp={spec.temperature}, thinking={spec.thinking_mode}]"
        for spec in config.models
    )
    sections.append(
        {
            "heading": "概览",
            "paragraphs": [
                f"- 实验编号：`{metrics['experiment_id']}`",
                f"- 配置指纹：`{config.fingerprint()}`",
                f"- 生成时间（UTC）：{metrics['generated_at']}",
                f"- 数据集：`{bundle.dataset_id}`；来源摘要：`{json.dumps(bundle.sources, ensure_ascii=False, sort_keys=True)}`",
                f"- 数据集版本/来源：已选择 {len(bundle.cases)} 条案例；工程划分：`{config.split}`；数据/标签/配对摘要：`{runtime_lock.get('dataset_digest')}` / `{runtime_lock.get('annotation_digest')}` / `{runtime_lock.get('pairs_digest')}`",
                f"- 标签状态：正式分类=`{label_status['formal_classification']}`；计数=`{json.dumps(label_status['counts'], ensure_ascii=False)}`；排除={json.dumps(label_status['excluded'], ensure_ascii=False)}",
                f"- 模型配置：{configs_text}",
                f"- 轮次/并发/超时/重试上限：{config.repeats} / {config.concurrency} / {config.timeout_seconds}s / {config.max_retries}",
                f"- 代码基线提交：`{environment.get('code_commit')}`；工作区有未提交修改：{environment.get('worktree_dirty_for_delivery')}",
                f"- 环境：Python {environment.get('python_version')}；Node {environment.get('node_version') or '未检测到'}；平台 {environment.get('platform')}；依赖：`{json.dumps(environment.get('packages'), ensure_ascii=False, sort_keys=True)}`",
                f"- **范围声明**：{mode_context['scope_statement']} 草案标签指标单独展示。",
                f"- **调用模式台账**：provider 请求计数={json.dumps(mode_context['provider_counts'], ensure_ascii=False)}；live 已配置={mode_context['live_configured']}；live 请求={mode_context['live_request_count']}；模拟请求={mode_context['simulated_request_count']}；离线适配器请求={mode_context['offline_request_count']}。",
                f"- 计划任务/已记录/未开始：{run_summary.get('plan_count')} / {run_summary.get('triage_runs_recorded')} / {run_summary.get('unstarted_task_count')}",
                f"- 任务状态：正常完成 {run_summary.get('completed_tasks')}，待复核 {run_summary.get('needs_review_tasks')}，模型/结构/执行失败 {run_summary.get('failed_tasks')}，待核对 {run_summary.get('pending_verification_tasks')}；多尝试任务数 {run_summary.get('duplicate_execution_task_count')}",
            ],
            "tables": [],
        }
    )
    # Group comparison: formal and provisional.
    def comparison_rows(section_key: str) -> list[list[str]]:
        rows = []
        for system in systems:
            classification = metrics["classification"][section_key]["systems"].get(system, {}).get("pooled", {})
            behavior = metrics["agent_behavior"].get(system, {})
            perf = metrics["performance_cost"]["systems"].get(system, {})
            rows.append(
                [
                    system,
                    _ratio_text(classification.get("accuracy")),
                    _num_text(classification.get("macro_f1")),
                    _ratio_text(classification.get("malicious_recall")),
                    _ratio_text(classification.get("false_auto_pass_rate")),
                    _ratio_text(behavior.get("validation_pass_rate")),
                    _num_text(behavior.get("average_tool_calls"), digits=2),
                    _num_text((perf.get("latency_ms") or {}).get("mean"), digits=2),
                ]
            )
        return rows
    comparison_headers = ["系统（模型::组）", "Accuracy", "Macro-F1", "恶意召回", "错误自动通过率", "程序校验通过率", "平均工具调用", "平均延迟 ms"]
    formal_status = metrics["classification"]["formal"]
    if formal_status["status"] == "available":
        formal_compare_paragraphs = ["正式分类指标只覆盖人工批准（approved）的标签。"]
        formal_compare_rows = comparison_rows("formal")
    else:
        formal_compare_paragraphs = [
            "**正式分类指标不可用**：没有满足人工确认要求的 approved 标签。"
            f"原因：{formal_status.get('reason')}。本报告不把这些结果写成正式模型成绩。"
        ]
        formal_compare_rows = []
    sections.append(
        {
            "heading": "组间比较（正式分类）",
            "paragraphs": formal_compare_paragraphs,
            "tables": [{"headers": comparison_headers, "rows": formal_compare_rows}] if formal_compare_rows else [],
        }
    )
    prelim_status = metrics["classification"]["preliminary"]
    if prelim_status["status"] == "available":
        sections.append(
            {
                "heading": "组间比较（草案/未确认标签，非正式）",
                "paragraphs": [
                    "以下数字来自尚未 approved 的标签（包括 V2 的 `draft_unreviewed` 映射 `draft`），只用于工程检查，不能当作正式质量证据。"
                ],
                "tables": [{"headers": comparison_headers, "rows": comparison_rows("preliminary")}],
            }
        )
    else:
        sections.append(
            {
                "heading": "组间比较（草案/未确认标签，非正式）",
                "paragraphs": [f"不可用：{prelim_status.get('reason')}"],
                "tables": [],
            }
        )
    # Confusion matrices.
    confusion_sections = []
    for key, title in (("formal", "正式"), ("preliminary", "草案/未确认（非正式）")):
        payload = metrics["classification"][key]
        if payload["status"] != "available":
            confusion_sections.append({"heading": f"混淆矩阵 — {title}", "paragraphs": [f"不可用：{payload.get('reason')}"], "tables": []})
            continue
        for system, data in payload["systems"].items():
            matrix = data["pooled"].get("confusion_matrix") or {}
            rows = []
            for expected in ("malicious", "suspicious", "benign"):
                line = matrix.get(expected, {})
                rows.append([expected, *(str(line.get(pred, 0)) for pred in ("malicious", "suspicious", "benign", "FAILED"))])
            confusion_sections.append(
                {
                    "heading": f"混淆矩阵 — {title} — {system}",
                    "paragraphs": [f"样本数（计划运行）={data['pooled']['n_planned_runs']}；有有效结构化输出={data['pooled']['n_scored_outputs']}；失败/缺失={data['pooled']['n_missing_or_failed_runs']}；待复核={data['pooled']['n_needs_review']}"],
                    "tables": [{"headers": ["Expected \\ Predicted", "malicious", "suspicious", "benign", "FAILED"], "rows": rows}],
                }
            )
    sections.extend(confusion_sections)
    # Pair & stability.
    stability = metrics["pair_metrics"].get("stability_all_outputs", {})
    stability_rows = [
        [
            system,
            str(data.get("planned_rounds")),
            str(data.get("alerts_with_multiple_scored_rounds")),
            str(data.get("verdict_changed_alerts")),
            _ratio_text(data.get("verdict_change_rate")),
            str(data.get("missing_or_failed_runs")),
        ]
        for system, data in stability.items()
    ]
    sections.append(
        {
            "heading": "多轮稳定性（不依赖标签的判定变化）",
            "paragraphs": ["仅比较同一系统、同一告警在至少两个有有效输出的轮次中的判定；缺失/失败轮次不算作变化。"],
            "tables": [
                {
                    "headers": ["系统", "计划轮次", "有≥2轮有效输出的告警", "判定变化告警数", "变化率", "缺失/失败运行数"],
                    "rows": stability_rows,
                }
            ],
        }
    )
    for key, title in (("formal", "正式"), ("preliminary", "草案/未确认（非正式）")):
        payload = metrics["pair_metrics"][key]
        rows = []
        if payload.get("status") == "available":
            for system, data in payload.get("systems", {}).items():
                if data.get("pair_count_eligible", 0) == 0:
                    continue
                rows.append(
                    [
                        system,
                        f"{data['both_correct_pairs']}/{data['pair_round_samples']} ({_ratio_text(data['both_correct_rate'])})",
                        _ratio_text(data.get("change_direction_accuracy")),
                        _ratio_text(data.get("irrelevant_consistency_rate")),
                        _ratio_text(data.get("irrelevant_consistent_and_correct_rate")),
                        str(data.get("false_benign_predictions")),
                        str(data.get("false_release_count")),
                        str(data.get("failed_runs")),
                        _num_text(data.get("best_round")),
                        _num_text(data.get("worst_round")),
                    ]
                )
        sections.append(
            {
                "heading": f"成对指标 — {title}",
                "paragraphs": (
                    [payload.get("notice") or "成对样本：同一对照对两侧必须进入同一划分；失败仍留在分母。"]
                    if payload.get("status") == "available"
                    else [f"不可用：{payload.get('reason')}"]
                ),
                "tables": (
                    [
                        {
                            "headers": ["系统", "全对", "关键变化方向", "无关一致的样本", "一致且正确", "错误良性预测", "错误自动放行", "失败运行", "最好轮次", "最差轮次"],
                            "rows": rows,
                        }
                    ]
                    if rows
                    else []
                ),
            }
        )
    # Behavior.
    behavior_rows = []
    for system in systems:
        b = metrics["agent_behavior"].get(system, {})
        coverage = b.get("required_tool_coverage") or {}
        tool_rate = b.get("tool_call_success_rate") or {}
        behavior_rows.append(
            [
                system,
                _ratio_text(coverage.get("value")),
                _ratio_text(b.get("task_completion_rate")),
                _ratio_text(b.get("validation_pass_rate")),
                _ratio_text(b.get("repair_rate")),
                _ratio_text(b.get("needs_review_rate")),
                _ratio_text(b.get("execution_failure_rate")),
                _ratio_text(b.get("schema_validation_failure_rate")),
                _num_text(b.get("average_tool_calls"), digits=2),
                _ratio_text(tool_rate.get("value")),
            ]
        )
    sections.append(
        {
            "heading": "Agent 行为与程序校验",
            "paragraphs": ["`validation_pass_rate` 只表示程序检查通过（status=completed），不等于判定正确，也不等于可以自动放行；`needs_review` 是单独状态。"],
            "tables": [
                {
                    "headers": ["系统", "必需工具覆盖", "有结构化输出率", "程序校验通过率", "修正率", "待复核率", "执行失败率", "结构失败率", "平均工具调用", "工具调用成功率"],
                    "rows": behavior_rows,
                }
            ],
        }
    )
    # Evidence/citations.
    evidence_rows = []
    for system in systems:
        e = metrics["evidence_citations"].get(system, {})
        key = e.get("key_evidence_recall") or {}
        gap = e.get("knowledge_gap_disclosure_rate") or {}
        evidence_rows.append(
            [
                system,
                _ratio_text(e.get("evidence_claim_coverage")),
                _ratio_text(e.get("citation_coverage")),
                _ratio_text(_availability(e.get("evidence_id_validity_rate"))),
                _ratio_text(_availability(e.get("citation_id_validity_rate"))),
                _ratio_text((key.get("formal") or {}).get("value")),
                _ratio_text((key.get("preliminary") or {}).get("value")),
                _ratio_text(_availability(gap)),
                "不可用（缺少独立语义支持标注）",
            ]
        )
    sections.append(
        {
            "heading": "证据与引用核验",
            "paragraphs": ["证据/引用 ID 有效率只检查 ID 是否来自本次成功工具返回；真实但无关的引用不会因此被判为错误。关键证据召回分别按正式 approved 与草案标签展示；语义支持率缺少独立标注，明确标为不可用。"],
            "tables": [
                {
                    "headers": ["系统", "证据声称覆盖", "引用覆盖", "证据 ID 有效率", "引用 ID 有效率", "关键证据召回（正式）", "关键证据召回（草案）", "知识缺口披露率", "语义支持率"],
                    "rows": evidence_rows,
                }
            ],
        }
    )
    # Retrieval.
    retrieval = metrics["retrieval"]
    if retrieval.get("available"):
        retrieval_rows = []
        for mode, data in retrieval["modes"].items():
            retrieval_rows.append(
                [
                    mode,
                    _ratio_text(data.get("hit_at_3")),
                    _ratio_text(data.get("hit_at_5")),
                    _num_text(data.get("mrr_at_3")),
                    _num_text(data.get("recall_at_3")),
                    _num_text(data.get("recall_at_5")),
                    _ratio_text(data.get("out_of_domain_false_recall_rate_at_3")),
                    _ratio_text(data.get("out_of_domain_false_recall_rate_at_5")),
                ]
            )
        retrieval_paragraphs = [retrieval.get("note") or ""]
        retrieval_tables = [
            {
                "headers": ["检索模式", "Hit@3", "Hit@5", "MRR@3", "Recall@3", "Recall@5", "域外误召回@3", "域外误召回@5"],
                "rows": retrieval_rows,
            }
        ]
    else:
        retrieval_paragraphs = [f"不可用：{retrieval.get('reason')}"]
        retrieval_tables = []
    sections.append(
        {
            "heading": "手册检索基准",
            "paragraphs": retrieval_paragraphs,
            "tables": retrieval_tables,
        }
    )
    # Performance/cost.
    perf_rows = []
    for system in systems:
        p = metrics["performance_cost"]["systems"].get(system, {})
        lat = p.get("latency_ms") or {}
        req = p.get("requests") or {}
        cost = p.get("estimated_cost") or {}
        cpc = p.get("cost_per_correct_verdict") or {}
        perf_rows.append(
            [
                system,
                _num_text(lat.get("mean"), digits=2),
                _num_text(lat.get("p50"), digits=2),
                _num_text(lat.get("p95"), digits=2),
                f"{lat.get('n_latencies', 0)} / {lat.get('n_missing_latency', 0)}",
                f"{req.get('total', 0)} / {req.get('real_provider', 0)} / {req.get('simulated', 0)}",
                _num_text(cost.get("real_known"), digits=8),
                _num_text(cost.get("simulated_known"), digits=8),
                (
                    f"{_num_text(cpc.get('value'), digits=8)} {cpc.get('currency') or ''}".strip()
                    if cpc.get("available")
                    else "不可用"
                ),
            ]
        )
    totals = usage.get("totals") or {}
    sections.append(
        {
            "heading": "耗时与费用",
            "paragraphs": [
                "延迟使用 latest task 的 `latency_ms`，P50/P95 采用最近秩法；缺失值不填补。请求数按所有尝试（含重试）统计，Token 缺失时保持未知、不填零。费用是按配置单价计算的 Token 估算，不是供应商最终账单；余额差列也未采集。",
                f"- 用量总览：{json.dumps({k: totals.get(k) for k in ('request_count', 'request_count_real_provider', 'request_count_simulated', 'request_count_local_not_applicable', 'token_usage_unknown_requests')}, ensure_ascii=False)}",
                f"- 计费分项：调用尝试 {totals.get('request_count')} 次；真实 provider 请求 {totals.get('request_count_real_provider')}；已知用量（真实）={json.dumps(totals.get('tokens_real_known'), ensure_ascii=False)}；未知计费/用量请求（真实+模拟）={totals.get('token_usage_unknown_requests')}；估算费用是 Token 估算，不是供应商最终结算。",
                f"- 估算费用（真实/provider）：{json.dumps(totals.get('estimated_cost_real'), ensure_ascii=False)}",
                f"- 估算费用（模拟，仅 synthetic）：{json.dumps(totals.get('estimated_cost_simulated'), ensure_ascii=False)}",
                f"- 供应商结算：{json.dumps(usage.get('provider_settlement'), ensure_ascii=False)}；余额观察：{json.dumps(usage.get('balance_delta'), ensure_ascii=False)}",
            ],
            "tables": [
                {
                    "headers": ["系统", "平均 ms", "P50 ms", "P95 ms", "有效/缺失延迟", "请求(总/真实/模拟)", "估算费用(真实)", "估算费用(模拟)", "每个正确判定的费用"],
                    "rows": perf_rows,
                }
            ],
        }
    )
    # Error cases.
    error_rows = [
        [
            str(item.get("task_id")),
            str(item.get("model_alias")),
            str(item.get("group")),
            str(item.get("round")),
            str(item.get("alert_id")),
            str(item.get("failure_types")),
            str(item.get("run_status")),
            str(item.get("expected_verdict")),
            str(item.get("predicted_verdict")),
            str(item.get("issues")),
            str(item.get("error")),
            str(item.get("evidence_ids")),
            str(item.get("citation_ids")),
            str(item.get("summary"))[:240],
        ]
        for item in failures[:80]
    ]
    sections.append(
        {
            "heading": "错误案例与失败记录",
            "paragraphs": [
                f"共 {len(failures)} 条；下表最多展示前 80 条，完整清单见 `failures.csv`。误判以及失败/待复核/缺失都会进入此表，但正式错误计数仍以 approved 标签为准。"
            ],
            "tables": (
                [
                    {
                        "headers": ["task_id", "模型", "组", "轮次", "告警", "失败类型", "运行状态", "期望", "预测", "issues", "error", "evidence_ids", "citation_ids", "模型摘要（节选）"],
                        "rows": error_rows,
                    }
                ]
                if error_rows
                else []
            ),
        }
    )
    # Limitations and recompute.
    sections.append(
        {
            "heading": "局限",
            "paragraphs": [
                f"- 标签状态：{json.dumps(label_status['counts'], ensure_ascii=False)}；正式分类={label_status['formal_classification']}。草案/未确认标签的指标不能作为最终模型质量结论。",
                mode_context["limitation"],
                "- `simulated` 模型和离线确定性模型不代表真实在线 LLM 的表现。不要将本报告的草案指标写成线上成绩。",
                "- 检索基准是知识库固定小集合上的离线测量，无独立专家标注；它不等于端到端分诊收益，也不替代模型消融。",
                "- 费用是使用公开配置单价的 Token 估算，缓存/分时价格仅按配置生效；不是供应商结算，不把余额差当账单。缺失用量保持未知。",
                "- 语义支持率不可用：没有独立语义支持标注。证据 ID 有效不等于引用与结论相关。",
                "- 无法从这份报告推断隐藏候选集或盲审标签上的表现；未使用任何外部盲审材料。",
            ],
            "tables": [],
        }
    )
    sections.append(
        {
            "heading": "复算步骤",
            "paragraphs": [
                "以下命令不调用任何模型，只读取本目录的逐条记录重新统计并核对 metrics.json、cases.csv、failures.csv 与 usage.json："
            ],
            "tables": [],
            "code": (
                f"python scripts/tracepilot.py recompute-experiment --experiment-dir {Path(metrics.get('experiment_dir', '')) if metrics.get('experiment_dir') else 'output/evaluations/' + metrics['experiment_id']}\n"
                "python -m pytest\n"
                "node --test"
            ),
        }
    )
    sections.append(
        {
            "heading": "本次产物",
            "paragraphs": [
                "- 必需产物：" + "、".join(f"`{name}`" for name in REQUIRED_ARTIFACTS),
                "- 追加审计文件：`journal.jsonl`（逐事件追加）、`lock.json`（运行指纹）、`config.json`（解析后的配置；不含密钥）",
            ],
            "tables": [],
        }
    )
    return sections


def _md_cell(value: Any) -> str:
    text = " ".join(str(value).split())
    text = text.replace("|", "\\|")
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    return text


def _render_markdown(
    *,
    experiment_id: str,
    sections: Sequence[Mapping[str, Any]],
) -> str:
    lines = [f"# TracePilot 离线评测报告 — {experiment_id}", ""]
    for section in sections:
        lines.extend([f"## {section['heading']}", ""])
        for paragraph in section.get("paragraphs", []):
            if not paragraph:
                continue
            lines.append(str(paragraph).replace("<", "&lt;").replace(">", "&gt;"))
            lines.append("")
        for table in section.get("tables", []):
            headers = table.get("headers") or []
            rows = table.get("rows") or []
            if not headers:
                continue
            lines.append("| " + " | ".join(_md_cell(item) for item in headers) + " |")
            lines.append("| " + " | ".join("---" for _ in headers) + " |")
            for row in rows:
                lines.append("| " + " | ".join(_md_cell(item) for item in row) + " |")
            lines.append("")
        if section.get("code"):
            lines.extend(["```bash", str(section["code"]), "```", ""])
    return "\n".join(lines).rstrip() + "\n"


def _render_html(
    *,
    experiment_id: str,
    sections: Sequence[Mapping[str, Any]],
) -> str:
    esc = html.escape
    body: list[str] = [
        "<!doctype html>",
        '<html lang="zh-CN"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>TracePilot 离线评测报告 — {esc(experiment_id)}</title>",
        "<style>"
        "body{font:14px/1.55 system-ui,-apple-system,'Segoe UI',sans-serif;max-width:1280px;margin:24px auto;padding:0 20px;color:#1f2933}"
        "h1{font-size:1.8rem}h2{border-bottom:1px solid #cbd5e1;padding-bottom:.25rem;margin-top:2rem}"
        "table{border-collapse:collapse;width:100%;margin:.7rem 0 1.4rem;font-size:12px}"
        "th,td{border:1px solid #cbd5e1;padding:4px 6px;text-align:left;vertical-align:top;overflow-wrap:anywhere}"
        "th{background:#f1f5f9}pre{background:#f8fafc;border:1px solid #cbd5e1;padding:10px;overflow:auto}"
        "</style></head><body>",
        f"<h1>TracePilot 离线评测报告 — {esc(experiment_id)}</h1>",
    ]
    for section in sections:
        body.append(f"<h2>{esc(str(section['heading']))}</h2>")
        for paragraph in section.get("paragraphs", []):
            if paragraph:
                body.append(f"<p>{esc(str(paragraph)).replace(chr(10), '<br>')}</p>")
        for table in section.get("tables", []):
            headers = table.get("headers") or []
            if not headers:
                continue
            body.append("<table><thead><tr>")
            body.extend(f"<th>{esc(str(item))}</th>" for item in headers)
            body.append("</tr></thead><tbody>")
            for row in table.get("rows") or []:
                body.append("<tr>")
                body.extend(f"<td>{esc(str(item))}</td>" for item in row)
                body.append("</tr>")
            body.append("</tbody></table>")
        if section.get("code"):
            body.append(f"<pre>{esc(str(section['code']))}</pre>")
    body.append("</body></html>")
    return "\n".join(body) + "\n"


def write_experiment_artifacts(
    *,
    experiment_dir: Path,
    config: ExperimentConfig,
    bundle: DatasetBundle,
    plan: Sequence[Any],
    latest_results: Sequence[Mapping[str, Any]],
    all_attempts: Sequence[Mapping[str, Any]],
    requests: Sequence[Mapping[str, Any]],
    usage: Mapping[str, Any],
    pricing: PricingTable | None,
    runtime_lock: Mapping[str, Any],
    environment: Mapping[str, Any],
    run_summary: Mapping[str, Any],
) -> dict[str, Any]:
    experiment_dir.mkdir(parents=True, exist_ok=True)
    metrics = compute_metrics(
        config=config,
        bundle=bundle,
        plan=plan,
        latest_results=latest_results,
        requests=requests,
        usage=usage,
        all_attempts=all_attempts,
    )
    metrics["experiment_dir"] = str(experiment_dir)
    case_rows, failure_rows = build_case_rows(
        config=config,
        bundle=bundle,
        plan=plan,
        latest_results=latest_results,
    )
    _write_csv(experiment_dir / "cases.csv", CASE_COLUMNS, case_rows)
    _write_csv(experiment_dir / "failures.csv", FAILURE_COLUMNS, failure_rows)
    results_payload = {
        "schema_version": "tracepilot-results/1.0",
        "experiment_id": config.effective_experiment_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "config_fingerprint": config.fingerprint(),
        "planned_tasks": [
            {
                "task_id": task.task_id,
                "order": task.order,
                "group": task.group,
                "model_alias": task.model_alias,
                "round": task.round,
                "alert_id": task.alert_id,
                "provider": task.provider,
                "requested_model": task.requested_model,
            }
            for task in plan
        ],
        "latest_results": list(latest_results),
        "all_attempts": list(all_attempts),
        "label_availability": bundle.annotation.availability({case.alert.id for case in bundle.cases}),
        "annotation_records": [
            record.model_dump(mode="json")
            for record in bundle.annotation.records()
            if record.case_id in {case.alert.id for case in bundle.cases}
        ],
        "pairs": list(bundle.pairs),
        "usage_totals": usage.get("totals"),
    }
    _write_json(experiment_dir / "results.json", results_payload)
    _write_json(experiment_dir / "metrics.json", metrics)
    _write_json(experiment_dir / "usage.json", dict(usage))
    sections = _build_sections(
        config=config,
        bundle=bundle,
        plan=plan,
        latest_results=latest_results,
        requests=requests,
        usage=usage,
        metrics=metrics,
        runtime_lock=runtime_lock,
        environment=environment,
        run_summary=run_summary,
        failures=failure_rows,
    )
    (experiment_dir / "report.md").write_text(
        _render_markdown(experiment_id=config.effective_experiment_id, sections=sections),
        encoding="utf-8",
    )
    (experiment_dir / "report.html").write_text(
        _render_html(experiment_id=config.effective_experiment_id, sections=sections),
        encoding="utf-8",
    )
    # Final manifest lists hashes of every stable artifact except itself.
    artifact_names = [
        *REQUIRED_ARTIFACTS,
        "journal.jsonl",
        "lock.json",
    ]
    artifacts = {}
    for name in sorted(set(artifact_names)):
        if name == "manifest.json":
            continue
        path = experiment_dir / name
        if path.is_file():
            artifacts[name] = {
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "bytes": path.stat().st_size,
            }
    manifest = {
        "schema_version": "tracepilot-experiment-manifest/1.0",
        "experiment_id": config.effective_experiment_id,
        "created_at": environment.get("generated_at"),
        "completed_at": datetime.now(timezone.utc).isoformat(),
        "config": config.public_dict(),
        "runtime_lock": dict(runtime_lock),
        "environment": dict(environment),
        "dataset": {
            "dataset_id": bundle.dataset_id,
            "case_count": len(bundle.cases),
            "case_ids": [case.alert.id for case in bundle.cases],
            "sources": bundle.sources,
            "split": bundle.split_info,
            "label_availability": bundle.annotation.availability(
                {case.alert.id for case in bundle.cases}
            ),
        },
        "plan": {
            "task_count": len(plan),
            "groups": list(sorted({task.group for task in plan})),
            "models": config.resolved_alias(),
            "repeats": config.repeats,
        },
        "run_summary": dict(run_summary),
        "artifacts": artifacts,
        "required_artifacts": list(REQUIRED_ARTIFACTS),
        "recompute_command": (
            f"python scripts/tracepilot.py recompute-experiment --experiment-dir {experiment_dir}"
        ),
        "paid_api_calls_made": _mode_context(config, requests)["paid_api_calls_made"],
        "mode_summary": {
            key: value
            for key, value in _mode_context(config, requests).items()
            if key not in {"scope_statement", "limitation"}
        },
        "notes": [
            "A live-configured run may still use a mock transport; paid state is unknown unless provider evidence exists.",
            "Offline/simulated model runs are not evidence of live model quality.",
            "Token cost is an estimate from token usage and configured rates, not an invoice.",
            "Usage includes all attempts and retries; missing usage fields are unknown, not zero.",
        ],
    }
    _write_json(experiment_dir / "manifest.json", manifest)
    return {
        "experiment_dir": str(experiment_dir),
        "files": [name for name in REQUIRED_ARTIFACTS if (experiment_dir / name).is_file()],
        "formal_classification": metrics["label_status"]["formal_classification"],
        "artifact_sha256": artifacts,
    }
