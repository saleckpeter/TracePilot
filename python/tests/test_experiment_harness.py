from __future__ import annotations

import csv
import argparse
import shlex
import copy
import hashlib
import json
from pathlib import Path
import shutil

import pytest

import tracepilot_agent.experiment_runner as experiment_runner
from tracepilot_agent.experiment_config import ExperimentConfig, ModelSpec
from tracepilot_agent.experiment_data import load_dataset_bundle
from tracepilot_agent.experiment_report import REQUIRED_ARTIFACTS, _mode_context, _render_html
from tracepilot_agent.experiment_runner import (
    ExperimentConfigMismatch,
    ExperimentRecoveryError,
    ExperimentRuntimeMismatch,
    SimulatedInterruption,
    run_experiment,
)
from tracepilot_agent.annotation import LabelRecord, transition_label
from tracepilot_agent.model_runtime import SimulatedTriageChatModel
from tracepilot_agent.recompute import recompute_experiment
from tracepilot_agent.repository import CaseRepository


def _sim(alias: str = "sim-a", *, usage: str = "complete", behavior: str = "offline") -> ModelSpec:
    return ModelSpec(
        alias=alias,
        provider="simulated",
        model="sim-balanced" if behavior == "offline" else "sim-cautious",
        simulation_behavior=behavior,  # type: ignore[arg-type]
        simulation_usage=usage,  # type: ignore[arg-type]
    )


def _config(tmp_path: Path, experiment_id: str, **overrides) -> ExperimentConfig:
    payload = {
        "experiment_id": experiment_id,
        "dataset": "contrastive",
        "pair_limit": 1,
        "models": [_sim()],
        "repeats": 1,
        "concurrency": 1,
        "timeout_seconds": 20,
        "max_retries": 0,
        "seed": 20261225,
        "output_dir": str(tmp_path / "output_evaluations"),
        "resume": False,
    }
    payload.update(overrides)
    return ExperimentConfig(**payload)


def _rehash_manifest(directory: Path) -> None:
    manifest_path = directory / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for name, info in manifest.get("artifacts", {}).items():
        target = directory / name
        if target.is_file():
            info["sha256"] = hashlib.sha256(target.read_bytes()).hexdigest()
            info["bytes"] = target.stat().st_size
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")


def test_resume_hint_reuses_resolved_config_and_cli_overrides(tmp_path, capsys):
    from tracepilot_agent.experiment_cli import add_experiment_subcommands, handle_experiment_command

    parser = argparse.ArgumentParser()
    add_experiment_subcommands(parser.add_subparsers())
    root = tmp_path / "custom results"
    args = parser.parse_args([
        "experiment", "--provider", "simulated", "--case-limit", "1",
        "--output-dir", str(root), "--interrupt-after-tasks", "1",
    ])
    assert handle_experiment_command(args, parser) == 130
    hint = capsys.readouterr().err.split("Resume with: ")[-1].strip()
    resume = parser.parse_args(shlex.split(hint)[2:])
    assert resume.resume and resume.config.parent.parent == root
    assert handle_experiment_command(resume, parser) == 0
    summary = json.loads((resume.config.parent / "manifest.json").read_text("utf-8"))["run_summary"]
    assert summary["skipped_completed_tasks"] == 1
    assert summary["tasks_executed_this_run"] == 3
    assert summary["duplicate_execution_task_count"] == 0


def test_small_run_writes_all_artifacts_and_recomputes(tmp_path: Path) -> None:
    config = _config(tmp_path, "small")
    result = run_experiment(config)
    directory = Path(result["artifact_dir"])
    assert directory == tmp_path / "output_evaluations" / "small"
    for name in REQUIRED_ARTIFACTS:
        assert (directory / name).is_file(), name
    assert result["plan_count"] == 8
    assert result["triage_runs_recorded"] == 8
    assert result["failed_tasks"] == 0
    assert result["duplicate_execution_task_count"] == 0
    metrics = json.loads((directory / "metrics.json").read_text(encoding="utf-8"))
    assert metrics["label_status"]["formal_classification"] == "unavailable"
    assert metrics["classification"]["formal"]["status"] == "unavailable"
    assert metrics["classification"]["preliminary"]["status"] == "available"
    assert metrics["label_status"]["counts"]["draft"] == 2
    assert metrics["label_status"]["counts"]["approved"] == 0
    system = "sim-a::agent_rag"
    assert system in metrics["classification"]["preliminary"]["systems"]
    assert metrics["pair_metrics"]["preliminary"]["status"] == "available"
    assert metrics["retrieval"]["available"] is True
    assert metrics["evidence_citations"][system]["evidence_id_validity_rate"]["available"] is True
    usage = json.loads((directory / "usage.json").read_text(encoding="utf-8"))
    assert usage["totals"]["simulated_usage_present"] is True
    assert usage["totals"]["request_count_real_provider"] == 0
    assert usage["totals"]["request_count_simulated"] > 0
    assert usage["totals"]["token_usage_unknown_requests"] == 0
    assert all(item["simulated"] for item in usage["by_request"])
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["paid_api_calls_made"] is False
    assert manifest["config"]["experiment_id"] == "small"
    assert manifest["runtime_lock"]["prompt_sha256"]["agent_rag"]
    assert manifest["runtime_lock"]["knowledge_sha256"]
    with (directory / "cases.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 8
    assert {row["label_is_formal"] for row in rows} == {"False"}
    html = (directory / "report.html").read_text(encoding="utf-8")
    assert "<script" not in html.lower()
    assert "正式分类指标不可用" in html
    recomputed = recompute_experiment(directory)
    assert recomputed["ok"] is True, recomputed["errors"]
    assert (directory / "recomputed_metrics.json").is_file()


def test_dry_run_writes_nothing_and_resume_skips_completed(tmp_path: Path) -> None:
    preview = run_experiment(_config(tmp_path, "preview", dry_run=True))
    assert preview["dry_run"] is True
    assert preview["plan_count"] == 8 and preview["scheduled_count"] == 8
    assert not (tmp_path / "output_evaluations").exists()

    config = _config(tmp_path, "preview")
    result = run_experiment(config)
    directory = Path(result["artifact_dir"])
    journal_before = (directory / "journal.jsonl").read_text(encoding="utf-8")
    resumed = run_experiment(config.model_copy(update={"resume": True}))
    assert resumed["tasks_executed_this_run"] == 0
    assert resumed["skipped_completed_tasks"] == 8
    assert resumed["duplicate_execution_task_count"] == 0
    assert len((directory / "journal.jsonl").read_text(encoding="utf-8").splitlines()) == len(
        journal_before.splitlines()
    )
    assert recompute_experiment(directory)["ok"] is True


def test_simulated_interruption_and_resume(tmp_path: Path) -> None:
    config = _config(tmp_path, "interrupted", interrupt_after_tasks=3)
    with pytest.raises(SimulatedInterruption):
        run_experiment(config)
    directory = tmp_path / "output_evaluations" / "interrupted"
    assert (directory / "journal.jsonl").is_file()
    assert not (directory / "report.md").exists()
    resumed = run_experiment(
        config.model_copy(update={"resume": True, "interrupt_after_tasks": None})
    )
    assert resumed["plan_count"] == 8
    assert resumed["tasks_executed_this_run"] == 5
    assert resumed["skipped_completed_tasks"] == 3
    assert resumed["triage_runs_recorded"] == 8
    assert resumed["duplicate_execution_task_count"] == 0
    assert resumed["failed_tasks"] == 0
    assert recompute_experiment(directory)["ok"] is True
    again = run_experiment(config.model_copy(update={"resume": True, "interrupt_after_tasks": None}))
    assert again["tasks_executed_this_run"] == 0
    assert again["skipped_completed_tasks"] == 8


def test_config_model_prompt_or_input_change_refuses_reuse(tmp_path: Path) -> None:
    config = _config(tmp_path, "lock-refusal")
    result = run_experiment(config)
    directory = Path(result["artifact_dir"])
    with pytest.raises(ExperimentConfigMismatch):
        run_experiment(config.model_copy(update={"resume": True, "repeats": 2}))
    lock_path = directory / "lock.json"
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    lock["prompt_sha256"]["agent_rag"] = "changed-prompt-hash"
    lock_path.write_text(json.dumps(lock, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(ExperimentRuntimeMismatch, match="prompt/knowledge"):
        run_experiment(config.model_copy(update={"resume": True}))

    # Input/annotation file content is part of the lock digest too.
    custom_dir = tmp_path / "custom"
    custom_dir.mkdir()
    repo = CaseRepository()
    case = repo.get("ALT-PY-001").model_copy(deep=True)
    case.ground_truth = None
    case.alert.id = "CUSTOM-LOCK-1"
    dataset_path = custom_dir / "cases.json"
    dataset_path.write_text(
        json.dumps({"dataset_id": "custom-lock", "cases": [case.model_dump(mode="json")]}, ensure_ascii=False),
        encoding="utf-8",
    )
    cfg = ExperimentConfig(
        experiment_id="custom-lock",
        dataset="custom",
        dataset_path=str(dataset_path),
        case_limit=1,
        models=[_sim()],
        output_dir=str(tmp_path / "custom_out"),
        timeout_seconds=20,
    )
    run_experiment(cfg)
    changed = json.loads(dataset_path.read_text(encoding="utf-8"))
    changed["cases"][0]["alert"]["title"] += " (changed input)"
    dataset_path.write_text(json.dumps(changed, ensure_ascii=False), encoding="utf-8")
    with pytest.raises(ExperimentRuntimeMismatch, match="dataset|config"):
        run_experiment(cfg.model_copy(update={"resume": True}))


def test_automatic_rate_limit_retry_preserves_attempts_and_unknown_usage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    remaining = [1]

    class RateLimitOnceModel(SimulatedTriageChatModel):
        def _generate(self, messages, stop=None, run_manager=None, **kwargs):
            if remaining[0] > 0:
                remaining[0] -= 1
                raise RuntimeError("RateLimitError: 429 too many requests")
            return super()._generate(messages, stop=stop, run_manager=run_manager, **kwargs)

    def fake_build(spec, *, alert_only, config):
        return RateLimitOnceModel(
            mode="alert_only" if alert_only else "agent",
            alias=spec.resolved_alias,
            behavior=spec.simulation_behavior,
            usage_style=spec.simulation_usage,
        )

    monkeypatch.setattr(experiment_runner, "build_configured_model", fake_build)
    result = run_experiment(_config(tmp_path, "rate-limit", max_retries=1))
    assert result["failed_tasks"] == 0
    assert result["attempt_records"] == 9
    assert result["duplicate_execution_task_count"] == 1
    directory = Path(result["artifact_dir"])
    saved = json.loads((directory / "results.json").read_text(encoding="utf-8"))
    failed = [item for item in saved["all_attempts"] if item["run_status"] == "model_call_failed"]
    assert len(failed) == 1
    assert "429" in (failed[0]["error"] or "")
    assert len(failed[0]["requests"]) == 1
    assert failed[0]["requests"][0]["failure_kind"] == "rate_limit"
    assert failed[0]["requests"][0]["usage_source"] == "simulated_missing"
    usage = json.loads((directory / "usage.json").read_text(encoding="utf-8"))
    assert usage["totals"]["token_usage_unknown_requests"] == 1
    assert recompute_experiment(directory)["ok"] is True


def test_unfinished_request_is_pending_and_never_silently_resent_until_explicit_retry(
    tmp_path: Path,
) -> None:
    config = _config(tmp_path, "pending")
    result = run_experiment(config)
    directory = Path(result["artifact_dir"])
    results = json.loads((directory / "results.json").read_text(encoding="utf-8"))
    target = next(
        item for item in results["latest_results"]
        if item["provider"] == "simulated" and item["group"] == "agent_rag"
    )
    target_id = target["task_id"]
    # Simulate the on-disk state of a real interrupted attempt: published
    # artifacts are not finalized yet; only config/lock/journal exist.
    for name in (
        "manifest.json",
        "results.json",
        "metrics.json",
        "cases.csv",
        "failures.csv",
        "usage.json",
        "report.md",
        "report.html",
        "recomputed_metrics.json",
    ):
        artifact = directory / name
        if artifact.exists():
            artifact.unlink()
    events = [
        json.loads(line)
        for line in (directory / "journal.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    trimmed = []
    for event in events:
        record = event.get("record") or {}
        if (
            event.get("event") in {"request_finished", "task_finished"}
            and record.get("task_id") == target_id
            and int(record.get("attempt") or 0) == 1
        ):
            continue
        trimmed.append(event)
    (directory / "journal.jsonl").write_text(
        "\n".join(json.dumps(item, ensure_ascii=False) for item in trimmed) + "\n",
        encoding="utf-8",
    )
    # Default resume must not re-send the task with an unknown outcome.
    resumed = run_experiment(config.model_copy(update={"resume": True}))
    assert resumed["tasks_executed_this_run"] == 0
    assert resumed["pending_verification_tasks"] == 1
    assert resumed["skipped_pending_tasks"] == 1
    usage_pending = json.loads((directory / "usage.json").read_text(encoding="utf-8"))
    pending_rows = [
        row for row in usage_pending["by_request"] if row["task_id"] == target_id and row["attempt"] == 1
    ]
    assert pending_rows and all(row["status"] == "pending_verification" for row in pending_rows)
    assert all(row["usage_complete"] is False for row in pending_rows)
    assert all(row["input_tokens"] is None for row in pending_rows)
    assert recompute_experiment(directory)["ok"] is True

    # Explicit retry creates a new attempt and keeps the old pending record.
    retried = run_experiment(
        config.model_copy(update={"resume": True, "retry_pending": True})
    )
    assert retried["tasks_executed_this_run"] == 1
    assert retried["pending_verification_tasks"] == 0
    assert retried["triage_runs_recorded"] == 8
    assert retried["duplicate_execution_task_count"] == 1
    saved = json.loads((directory / "results.json").read_text(encoding="utf-8"))
    target_attempts = [item for item in saved["all_attempts"] if item["task_id"] == target_id]
    assert [item["attempt"] for item in target_attempts] == [1, 2]
    assert target_attempts[0]["run_status"] == "pending_verification"
    assert target_attempts[1]["run_status"] == "completed"
    assert recompute_experiment(directory)["ok"] is True


def test_recovery_refuses_missing_empty_or_rewound_journal_and_missing_id(
    tmp_path: Path,
) -> None:
    config = _config(tmp_path, "recovery")
    result = run_experiment(config)
    source = Path(result["artifact_dir"])
    original_lines = (source / "journal.jsonl").read_text(encoding="utf-8").splitlines()
    last_start = max(
        index
        for index, line in enumerate(original_lines)
        if json.loads(line).get("event") == "task_started"
    )
    for gap in ("absent", "empty", "tail_truncated"):
        out = tmp_path / gap
        dest = out / "recovery"
        shutil.copytree(source, dest)
        if gap == "absent":
            (dest / "journal.jsonl").unlink()
        elif gap == "empty":
            (dest / "journal.jsonl").write_text("", encoding="utf-8")
        else:
            (dest / "journal.jsonl").write_text(
                "\n".join(original_lines[:last_start]) + "\n", encoding="utf-8"
            )
        preview = config.model_copy(
            update={"output_dir": str(out), "resume": True, "dry_run": True}
        )
        with pytest.raises(ExperimentRecoveryError) as error:
            run_experiment(preview)
        if gap == "tail_truncated":
            assert len(error.value.pending_task_ids) == 1
        else:
            assert len(error.value.pending_task_ids) == 8
        assert "Recovery refused" in str(error.value)

    with pytest.raises(ExperimentRecoveryError, match="experiment_id"):
        run_experiment(
            config.model_copy(
                update={"experiment_id": None, "resume": True, "dry_run": True}
            )
        )
    with pytest.raises(ExperimentRecoveryError, match="original non-empty experiment directory"):
        run_experiment(
            config.model_copy(
                update={
                    "experiment_id": "mistyped",
                    "resume": True,
                    "dry_run": False,
                }
            )
        )
    assert not (tmp_path / "output_evaluations" / "mistyped").exists()
    empty_root = tmp_path / "empty-root"
    (empty_root / "empty").mkdir(parents=True)
    with pytest.raises(ExperimentRecoveryError, match="original non-empty experiment directory"):
        run_experiment(
            config.model_copy(
                update={
                    "experiment_id": "empty",
                    "output_dir": str(empty_root),
                    "resume": True,
                    "dry_run": True,
                }
            )
        )
    normal = run_experiment(
        config.model_copy(update={"resume": True, "dry_run": True})
    )
    assert normal["scheduled_count"] == 0
    assert normal["skipped_completed"] == 8


def test_price_file_change_blocks_resume(tmp_path: Path) -> None:
    rates = tmp_path / "rates.json"
    rule = {
        "model": "sim-balanced",
        "currency": "USD",
        "effective_date": "2026-01-01",
        "timezone": "UTC",
        "source": "test-only arithmetic fixture",
        "input_per_million": 2.0,
        "output_per_million": 8.0,
        "cache_hit_per_million": 0.5,
        "cache_miss_per_million": 2.0,
    }
    rates.write_text(json.dumps({"rules": [rule]}), encoding="utf-8")
    config = _config(tmp_path, "price-freeze", pricing_path=str(rates))
    run_experiment(config)
    rule["input_per_million"] = 999.0
    rates.write_text(json.dumps({"rules": [rule]}), encoding="utf-8")
    with pytest.raises(ExperimentRuntimeMismatch, match="pricing"):
        run_experiment(config.model_copy(update={"resume": True, "dry_run": True}))


def test_custom_loader_rejects_annotation_identity_duplicates_and_bad_splits(
    tmp_path: Path,
) -> None:
    case = load_dataset_bundle(ExperimentConfig(dataset="contrastive", pair_limit=1)).cases[0]
    dataset = tmp_path / "custom.json"
    dataset.write_text(
        json.dumps({"dataset_id": "data-A", "cases": [case.model_dump(mode="json")]}, ensure_ascii=False),
        encoding="utf-8",
    )
    labels = tmp_path / "review.json"
    base_config = ExperimentConfig(dataset="custom", dataset_path=str(dataset), case_limit=1)
    labelled = base_config.model_copy(update={"annotations_path": str(labels)})

    def approved(verdict: str) -> dict:
        return transition_label(
            LabelRecord(case_id=case.alert.id),
            action="approve",
            actor="fixture-only",
            expected_verdict=verdict,
            explicit_confirmation=True,
        ).model_dump(mode="json")

    labels.write_text(
        json.dumps({"dataset_id": "data-B", "records": [approved("benign")]}, ensure_ascii=False),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="dataset_id"):
        load_dataset_bundle(labelled)

    labels.write_text(
        json.dumps(
            {"dataset_id": "data-A", "records": [approved("benign"), approved("malicious")]},
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Duplicate annotation"):
        load_dataset_bundle(labelled)

    root = Path(__file__).resolve().parents[2]
    original_split = json.loads(
        (root / "evaluations/splits/contrastive-v2.json").read_text(encoding="utf-8")
    )
    overlap = tmp_path / "split-overlap.json"
    mutated = json.loads(json.dumps(original_split))
    dev_id = sorted(mutated["splits"]["dev"]["case_ids"])[0]
    mutated["splits"]["holdout"]["case_ids"].append(dev_id)
    overlap.write_text(json.dumps(mutated, ensure_ascii=False), encoding="utf-8")
    with pytest.raises(ValueError, match="assigned to both"):
        load_dataset_bundle(
            ExperimentConfig(
                dataset="contrastive", split_manifest=str(overlap), split="holdout"
            )
        )
    stale = tmp_path / "split-stale.json"
    mutated = json.loads(json.dumps(original_split))
    mutated["source"]["cases_sha256"] = "0" * 64
    stale.write_text(json.dumps(mutated, ensure_ascii=False), encoding="utf-8")
    with pytest.raises(ValueError, match="cases_sha256"):
        load_dataset_bundle(
            ExperimentConfig(
                dataset="contrastive", split_manifest=str(stale), split="holdout"
            )
        )


def test_nested_scoring_metadata_is_rejected_for_custom_case(tmp_path: Path) -> None:
    case = load_dataset_bundle(ExperimentConfig(dataset="contrastive", pair_limit=1)).cases[0]
    dirty = case.model_copy(deep=True)
    dirty.alert.id = "NESTED-ANSWER-PROBE"
    dirty.events[0].details["meta"] = {
        "expected_verdict": "benign",
        "label_reason": "SYNTHETIC-NESTED-MARKER",
    }
    dataset = tmp_path / "nested.json"
    dataset.write_text(
        json.dumps({"dataset_id": "nested-A", "cases": [dirty.model_dump(mode="json")]}, ensure_ascii=False),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="forbidden scoring metadata"):
        load_dataset_bundle(
            ExperimentConfig(dataset="custom", dataset_path=str(dataset), case_limit=1)
        )


def test_scoring_field_name_variants_are_rejected(tmp_path: Path) -> None:
    from tracepilot_agent.answer_isolation import find_forbidden_keys

    found = find_forbidden_keys(
        {"annotation": {"Label_Reason": "x"}, "items": [{"expectedVerdict": "benign"}]}
    )
    assert "annotation.Label_Reason" in found
    assert "items[0].expectedVerdict" in found
    case = load_dataset_bundle(ExperimentConfig(dataset="contrastive", pair_limit=1)).cases[0]
    for index, variant in enumerate(
        (
            {"Label_Reason": "SYNTHETIC-SCORING-MARKER"},
            {"expectedVerdict": "SYNTHETIC-SCORING-MARKER"},
            {"nested": [{"Expected_Verdict": "SYNTHETIC-SCORING-MARKER"}]},
        )
    ):
        dirty = case.model_copy(deep=True)
        dirty.alert.id = f"VARIANT-PROBE-{index}"
        dirty.events[0].details["annotation"] = variant
        dataset = tmp_path / f"variant-{index}.json"
        dataset.write_text(
            json.dumps({"dataset_id": "variant-A", "cases": [dirty.model_dump(mode="json")]}, ensure_ascii=False),
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="forbidden scoring metadata"):
            load_dataset_bundle(
                ExperimentConfig(dataset="custom", dataset_path=str(dataset), case_limit=1)
            )


def test_contradictory_duplicate_pair_labels_are_rejected(tmp_path: Path) -> None:
    seed = load_dataset_bundle(ExperimentConfig(dataset="contrastive", pair_limit=1))
    pair = copy.deepcopy(seed.pairs[0])
    conflict = copy.deepcopy(pair)
    conflict["pair_id"] = "conflict"
    prior = pair["expected_verdicts"]["base"]
    conflict["expected_verdicts"]["base"] = "malicious" if prior != "malicious" else "benign"
    cases_file = tmp_path / "cases.json"
    labels_file = tmp_path / "labels.json"
    cases_file.write_text(
        json.dumps({"dataset_id": "fixture", "cases": [c.model_dump(mode="json") for c in seed.cases]}, ensure_ascii=False),
        encoding="utf-8",
    )
    config = ExperimentConfig(
        dataset="custom",
        dataset_path=str(cases_file),
        annotations_path=str(labels_file),
    )
    labels_file.write_text(
        json.dumps({"dataset_id": "fixture", "pairs": [pair]}, ensure_ascii=False),
        encoding="utf-8",
    )
    valid = load_dataset_bundle(config)
    assert len(valid.pairs) == 1
    labels_file.write_text(
        json.dumps({"dataset_id": "fixture", "pairs": [pair, conflict]}, ensure_ascii=False),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Duplicate or conflicting|Duplicate pair_id"):
        load_dataset_bundle(config)


def test_report_mode_is_derived_from_provider_ledger() -> None:
    simulated = _config(Path("."), "mode-sim")
    sim_context = _mode_context(simulated, [])
    assert "本报告只来自离线/模拟执行" in sim_context["scope_statement"]
    assert sim_context["paid_api_calls_made"] is False

    live_config = ExperimentConfig(
        dataset="contrastive",
        case_limit=1,
        models=[
            ModelSpec(
                alias="mock",
                provider="live",
                model="mock",
                base_url="https://example.invalid/v1",
            )
        ],
    )
    live_context = _mode_context(live_config, [{"provider": "live", "simulated": False}])
    assert "本报告只来自离线/模拟执行" not in live_context["scope_statement"]
    assert live_context["paid_api_calls_made"] == "unknown"
    assert live_context["has_live"] is True


def test_recording_model_keeps_bound_tool_definitions_and_usage() -> None:
    import httpx
    from langchain_core.messages import HumanMessage
    from langchain_openai import ChatOpenAI

    from tracepilot_agent.model_runtime import (
        RecordingBoundRunnable,
        RecordingChatModel,
    )

    captured: list[dict] = []

    def reply(request: httpx.Request) -> httpx.Response:
        captured.append(json.loads(request.content))
        return httpx.Response(
            200,
            json={
                "id": "mock",
                "model": "mock",
                "object": "chat.completion",
                "created": 1,
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "{}"},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {
                    "prompt_tokens": 1000,
                    "completion_tokens": 20,
                    "total_tokens": 1020,
                    "prompt_cache_hit_tokens": 800,
                    "prompt_cache_miss_tokens": 200,
                    "completion_tokens_details": {"reasoning_tokens": 8},
                },
            },
        )

    class Recorder:
        def __init__(self) -> None:
            self.started = 0
            self.finished = None

        def start_request(self) -> None:
            self.started += 1

        def finish_message(self, message, duration_ms) -> None:
            self.finished = (message, duration_ms)

        def finish_error(self, error, duration_ms) -> None:
            raise AssertionError(f"unexpected model error: {error}")

    recorder = Recorder()
    tools = [
        {
            "type": "function",
            "function": {
                "name": "foo",
                "description": "foo description",
                "parameters": {"type": "object", "properties": {}},
            },
        },
        {
            "type": "function",
            "function": {
                "name": "bar",
                "description": "bar description",
                "parameters": {"type": "object", "properties": {}},
            },
        },
    ]
    with httpx.Client(transport=httpx.MockTransport(reply), trust_env=False) as client:
        raw = ChatOpenAI(
            api_key="local-placeholder",
            base_url="https://example.invalid/v1",
            model="mock",
            use_responses_api=False,
            http_client=client,
            max_retries=0,
        )
        bound = RecordingChatModel(inner=raw, recorder=recorder).bind_tools(tools)
        assert isinstance(bound, RecordingBoundRunnable)
        message = bound.invoke([HumanMessage(content="hello")])
    assert recorder.started == 1
    assert recorder.finished is not None
    assert sorted(item["function"]["name"] for item in captured[0]["tools"]) == ["bar", "foo"]
    assert message.usage_metadata["input_tokens"] == 1000
    assert message.usage_metadata["output_tokens"] == 20
    assert message.response_metadata["token_usage"]["prompt_cache_hit_tokens"] == 800


def test_deadline_seals_request_gate_and_archives_late_usage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import threading
    import time

    import httpx
    from langchain_openai import ChatOpenAI as RealChatOpenAI

    import tracepilot_agent.model_runtime as model_runtime
    from tracepilot_agent.agent import InvestigationAgent

    agent = InvestigationAgent()
    reference = {
        "alert_only": agent.run_alert_only("ALT-PY-001", provider="offline").model_dump(mode="json"),
        "agent_tools_only": agent.run(
            "ALT-PY-001", provider="offline", use_rag=False
        ).model_dump(mode="json"),
        "agent_rag": agent.run(
            "ALT-PY-001", provider="offline", use_rag=True
        ).model_dump(mode="json"),
    }
    release = threading.Event()
    waiting = threading.Event()
    seen: list[tuple[str, int]] = []

    def endpoint(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        tools = body.get("tools") or []
        messages = body["messages"]
        group = {0: "alert_only", 2: "agent_tools_only", 3: "agent_rag"}[len(tools)]
        tool_messages = [message for message in messages if message.get("role") == "tool"]
        seen.append((group, len(tool_messages)))
        if group == "agent_rag" and not tool_messages:
            waiting.set()
            if not release.wait(timeout=10):
                raise TimeoutError("test endpoint was never released")
        row = reference[group]
        usage = {
            "prompt_tokens": 1000,
            "completion_tokens": 20,
            "total_tokens": 1020,
            "prompt_cache_hit_tokens": 800,
            "prompt_cache_miss_tokens": 200,
        }
        calls = row.get("tool_calls") or []
        if calls and not tool_messages:
            message = {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": call["id"],
                        "type": "function",
                        "function": {
                            "name": call["name"],
                            "arguments": json.dumps(call["args"], ensure_ascii=False),
                        },
                    }
                    for call in calls
                ],
            }
            finish_reason = "tool_calls"
        else:
            message = {
                "role": "assistant",
                "content": json.dumps(row["output"], ensure_ascii=False),
            }
            finish_reason = "stop"
        return httpx.Response(
            200,
            json={
                "id": "mock",
                "model": "mock",
                "object": "chat.completion",
                "created": 1,
                "choices": [{"index": 0, "message": message, "finish_reason": finish_reason}],
                "usage": usage,
            },
        )

    monkeypatch.setenv("TP_DEADLINE_DUMMY", "local-placeholder")
    config = ExperimentConfig(
        dataset="legacy",
        case_limit=1,
        experiment_id="deadline",
        output_dir=str(tmp_path / "deadline_out"),
        models=[
            ModelSpec(
                alias="mock",
                provider="live",
                model="mock",
                api_key_env="TP_DEADLINE_DUMMY",
                base_url="https://example.invalid/v1",
            )
        ],
        timeout_seconds=0.5,
    )
    with httpx.Client(transport=httpx.MockTransport(endpoint), trust_env=False) as client:
        real_constructor = RealChatOpenAI

        def local_chat_openai(**kwargs):
            return real_constructor(**kwargs, http_client=client)

        monkeypatch.setattr(model_runtime, "ChatOpenAI", local_chat_openai)
        result = run_experiment(config)
        directory = Path(result["artifact_dir"])
        saved = json.loads((directory / "results.json").read_text(encoding="utf-8"))
        rag = next(row for row in saved["latest_results"] if row["group"] == "agent_rag")
        assert rag["run_status"] == "pending_verification"
        usage = json.loads((directory / "usage.json").read_text(encoding="utf-8"))
        assert len(seen) == usage["totals"]["request_count"]
        before = len(seen)
        preview = run_experiment(
            config.model_copy(update={"resume": True, "dry_run": True})
        )
        assert preview["scheduled_count"] == 0
        retry_preview = run_experiment(
            config.model_copy(
                update={"resume": True, "retry_failed": True, "dry_run": True}
            )
        )
        assert retry_preview["scheduled_count"] == 0
        journal_path = directory / "journal.jsonl"
        before_hash = hashlib.sha256(journal_path.read_bytes()).hexdigest()
        waiting.wait(timeout=2)
        release.set()
        deadline = time.time() + 4
        late_path = directory / "late_requests.jsonl"
        while time.time() < deadline and not late_path.is_file():
            time.sleep(0.02)
        time.sleep(0.15)
        assert len(seen) == before
        assert hashlib.sha256(journal_path.read_bytes()).hexdigest() == before_hash
        assert late_path.is_file()
        late = [json.loads(line) for line in late_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert late and late[-1]["late_only"] is True
        assert late[-1]["published_ledger_mutated"] is False
        assert late[-1]["group"] == "agent_rag"
        manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
        assert manifest["artifacts"]["journal.jsonl"]["sha256"] == before_hash
        assert recompute_experiment(directory, write=False)["ok"] is True


def test_unlabelled_custom_dataset_runs_execution_metrics_but_no_classification(tmp_path: Path) -> None:
    repo = CaseRepository()
    case = repo.get("ALT-PY-001").model_copy(deep=True)
    case.ground_truth = None
    case.alert.id = "UNLABELLED-001"
    dataset = tmp_path / "unlabelled.json"
    dataset.write_text(
        json.dumps({"dataset_id": "unlabelled-demo", "cases": [case.model_dump(mode="json")]}, ensure_ascii=False),
        encoding="utf-8",
    )
    config = ExperimentConfig(
        experiment_id="unlabelled-run",
        dataset="custom",
        dataset_path=str(dataset),
        case_limit=1,
        models=[_sim("sim-a")],
        output_dir=str(tmp_path / "out"),
        timeout_seconds=20,
    )
    result = run_experiment(config)
    directory = Path(result["artifact_dir"])
    metrics = json.loads((directory / "metrics.json").read_text(encoding="utf-8"))
    assert metrics["classification"]["formal"]["status"] == "unavailable"
    assert metrics["classification"]["preliminary"]["status"] == "unavailable"
    assert metrics["label_status"]["counts"]["pending"] == 1
    assert metrics["label_status"]["approved_count"] == 0
    assert metrics["agent_behavior"]["sim-a::agent_rag"]["planned_tasks"] == 1
    assert metrics["agent_behavior"]["sim-a::agent_rag"]["validation_pass_rate"] == 1.0
    assert metrics["evidence_citations"]["sim-a::agent_rag"]["citation_coverage"] == 1.0
    assert recompute_experiment(directory)["ok"] is True
    with (directory / "cases.csv").open(encoding="utf-8", newline="") as handle:
        row = next(csv.DictReader(handle))
    assert row["label_review_status"] == "pending"
    assert row["expected_verdict"] == ""
    assert row["correct_formal"] == ""


def test_two_models_two_rounds_two_complete_pairs_drill(tmp_path: Path) -> None:
    config = _config(
        tmp_path,
        "drill",
        pair_limit=2,
        repeats=2,
        concurrency=2,
        max_retries=1,
        models=[
            _sim("sim-a-balanced", usage="complete", behavior="offline"),
            _sim("sim-b-cautious", usage="with_cache_reasoning", behavior="always_suspicious"),
        ],
    )
    result = run_experiment(config)
    directory = Path(result["artifact_dir"])
    assert result["plan_count"] == 56
    assert result["triage_runs_recorded"] == 56
    assert result["failed_tasks"] == 0
    assert result["duplicate_execution_task_count"] == 0
    metrics = json.loads((directory / "metrics.json").read_text(encoding="utf-8"))
    assert metrics["classification"]["formal"]["status"] == "unavailable"
    assert metrics["classification"]["preliminary"]["status"] == "available"
    for system in (
        "sim-a-balanced::alert_only",
        "sim-a-balanced::agent_tools_only",
        "sim-a-balanced::agent_rag",
        "sim-b-cautious::alert_only",
        "sim-b-cautious::agent_tools_only",
        "sim-b-cautious::agent_rag",
    ):
        entry = metrics["classification"]["preliminary"]["systems"][system]
        assert entry["pooled"]["n_planned_runs"] == 8  # 4 cases x 2 rounds
        assert entry["pooled"]["n_scored_outputs"] == 8
        assert len(entry["by_round"]) == 2
        assert entry["multi_round_mean_std"]["accuracy"]["rounds_with_value"] == 2
        assert entry["best_round"] in {"1", "2"}
        assert metrics["pair_metrics"]["preliminary"]["systems"][system]["pair_count_eligible"] == 2
        assert metrics["pair_metrics"]["preliminary"]["systems"][system]["pair_round_samples"] == 4
        stability = metrics["pair_metrics"]["stability_all_outputs"][system]
        assert stability["planned_rounds"] == 2
        assert stability["alerts_with_multiple_scored_rounds"] == 4
    usage = json.loads((directory / "usage.json").read_text(encoding="utf-8"))
    assert usage["totals"]["simulated_usage_present"] is True
    assert usage["totals"]["request_count_real_provider"] == 0
    assert usage["totals"]["request_count_simulated"] == usage["totals"]["request_count"]
    assert usage["totals"]["token_usage_unknown_requests"] == 0
    assert usage["totals"]["tokens_simulated_known"]["total_tokens_known"] > 0
    with_cache = [
        row for row in usage["by_request"]
        if row["model_alias"] == "sim-b-cautious" and row["cache_hit_tokens"] is not None
    ]
    assert with_cache and all(row["cache_hit_tokens"] <= row["input_tokens"] for row in with_cache)
    # deterministic simulated models must not change verdicts across identical rounds
    for system, stability in metrics["pair_metrics"]["stability_all_outputs"].items():
        assert stability["verdict_changed_alerts"] == 0
    assert recompute_experiment(directory)["ok"] is True
    assert (directory / "report.html").is_file()


def test_recompute_detects_tampered_metrics_and_csv(tmp_path: Path) -> None:
    result = run_experiment(_config(tmp_path, "tamper"))
    directory = Path(result["artifact_dir"])
    metrics_path = directory / "metrics.json"
    original_metrics_text = metrics_path.read_text(encoding="utf-8")
    metrics = json.loads(original_metrics_text)
    metrics["classification"]["preliminary"]["systems"]["sim-a::agent_rag"]["pooled"]["accuracy"] += 0.01
    metrics_path.write_text(json.dumps(metrics, ensure_ascii=False, indent=2), encoding="utf-8")
    tampered = recompute_experiment(directory)
    assert tampered["ok"] is False
    assert any("accuracy" in error for error in tampered["errors"])

    metrics_path.write_text(original_metrics_text, encoding="utf-8")
    cases_path = directory / "cases.csv"
    with cases_path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        fieldnames = reader.fieldnames
        rows = list(reader)
    mutated = []
    changed = False
    for row in rows:
        if not changed and row["group"] == "agent_rag":
            row["predicted_verdict"] = "benign" if row["predicted_verdict"] != "benign" else "malicious"
            changed = True
        mutated.append(row)
    with cases_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(mutated)
    tampered_csv = recompute_experiment(directory)
    assert tampered_csv["ok"] is False
    assert any("cases.csv" in error for error in tampered_csv["errors"])


def test_report_html_escapes_untrusted_log_and_model_text() -> None:
    rendered = _render_html(
        experiment_id="escape-probe",
        sections=[
            {
                "heading": "错误案例",
                "paragraphs": ["日志正文：<script>alert('log')</script>"],
                "tables": [
                    {
                        "headers": ["字段"],
                        "rows": [["模型输出：<img src=x onerror=alert(1)>"]],
                    }
                ],
            }
        ],
    )
    assert "<script>" not in rendered
    assert "<img src=x" not in rendered
    assert "&lt;script&gt;alert(&#x27;log&#x27;)&lt;/script&gt;" in rendered
    assert "&lt;img src=x onerror=alert(1)&gt;" in rendered


def test_recompute_detects_logical_tampering_even_after_manifest_rehash(
    tmp_path: Path,
) -> None:
    result = run_experiment(_config(tmp_path, "tamper-logic"))
    base = Path(result["artifact_dir"])

    def copy_case(name: str) -> Path:
        target = tmp_path / name
        shutil.copytree(base, target)
        return target

    # Formal unavailable status changed to available without approved labels.
    directory = copy_case("tamper-formal-status")
    metrics_path = directory / "metrics.json"
    metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
    metrics["classification"]["formal"]["status"] = "available"
    metrics_path.write_text(json.dumps(metrics, ensure_ascii=False, indent=2), encoding="utf-8")
    _rehash_manifest(directory)
    check = recompute_experiment(directory, write=False)
    assert check["ok"] is False
    assert any("formal.status" in error for error in check["errors"])

    # Retrieval aggregate changed while all per-query inputs remain unchanged.
    directory = copy_case("tamper-retrieval")
    metrics_path = directory / "metrics.json"
    metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
    metrics["retrieval"]["modes"]["raw_bm25"]["hit_at_3"] = 0.1234
    metrics_path.write_text(json.dumps(metrics, ensure_ascii=False, indent=2), encoding="utf-8")
    _rehash_manifest(directory)
    check = recompute_experiment(directory, write=False)
    assert check["ok"] is False
    assert any("retrieval.raw_bm25.hit_at_3" in error for error in check["errors"])

    # Real spend reported for a run containing only simulated requests.
    directory = copy_case("tamper-real-cost")
    usage_path = directory / "usage.json"
    usage = json.loads(usage_path.read_text(encoding="utf-8"))
    usage["totals"]["estimated_cost_real"].update(
        available=True, currency="USD", estimated_cost=999
    )
    usage_path.write_text(json.dumps(usage, ensure_ascii=False, indent=2), encoding="utf-8")
    _rehash_manifest(directory)
    check = recompute_experiment(directory, write=False)
    assert check["ok"] is False
    assert any("estimated_cost_real" in error for error in check["errors"])

    # A draft CSV row relabelled as formal.
    directory = copy_case("tamper-formal-flag")
    cases_path = directory / "cases.csv"
    with cases_path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        fieldnames = reader.fieldnames
        rows = list(reader)
    rows[0]["label_is_formal"] = "true"
    with cases_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    _rehash_manifest(directory)
    check = recompute_experiment(directory, write=False)
    assert check["ok"] is False
    assert any("label_is_formal" in error for error in check["errors"])

    # A duplicate failure row must not disappear into a set comparison.
    directory = copy_case("tamper-duplicate-failure")
    failures_path = directory / "failures.csv"
    with failures_path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        failure_fields = reader.fieldnames
        failures = list(reader)
    failures.append(dict(failures[0]))
    with failures_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=failure_fields)
        writer.writeheader()
        writer.writerows(failures)
    _rehash_manifest(directory)
    check = recompute_experiment(directory, write=False)
    assert check["ok"] is False
    assert any("failures.csv mismatch" in error for error in check["errors"])

    # A per-model aggregate changed while totals and raw requests stay intact.
    directory = copy_case("tamper-by-model")
    usage_path = directory / "usage.json"
    usage = json.loads(usage_path.read_text(encoding="utf-8"))
    model_key = next(iter(usage["by_model"]))
    usage["by_model"][model_key]["tokens_simulated_known"]["input_tokens_known"] += 50_000
    usage_path.write_text(json.dumps(usage, ensure_ascii=False, indent=2), encoding="utf-8")
    _rehash_manifest(directory)
    check = recompute_experiment(directory, write=False)
    assert check["ok"] is False
    assert any(
        "usage.by_model" in error and "input_tokens_known" in error
        for error in check["errors"]
    )

    # Move tokens between two requests without changing totals or model groups.
    directory = copy_case("tamper-by-request")
    usage_path = directory / "usage.json"
    usage = json.loads(usage_path.read_text(encoding="utf-8"))
    first, second = usage["by_request"][0], usage["by_request"][1]
    assert all(
        isinstance(row.get(field), int)
        for row in (first, second)
        for field in ("input_tokens", "total_tokens")
    )
    for row, delta in ((first, 25), (second, -25)):
        row["input_tokens"] += delta
        row["total_tokens"] += delta
    usage_path.write_text(json.dumps(usage, ensure_ascii=False, indent=2), encoding="utf-8")
    _rehash_manifest(directory)
    check = recompute_experiment(directory, write=False)
    assert check["ok"] is False
    assert any(
        "usage request" in error and "input_tokens" in error
        for error in check["errors"]
    )
