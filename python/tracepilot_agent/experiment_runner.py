"""Resumable, per-request-accounted offline evaluation orchestration.

The old CLI evaluation path in :mod:`tracepilot_agent.evaluation` is left
untouched.  This module reuses its deterministic baseline and
``InvestigationAgent`` run methods, preserving the four group names.  Every
attempt is appended to a journal before/after the external request so an
interrupted or unknown outcome can never be silently re-sent.
"""

from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import threading
import time
from typing import Any, Iterable, Mapping

from .agent import (
    ALERT_ONLY_PROMPT,
    OUTPUT_CONTRACT,
    REPAIR_PROMPT,
    InvestigationAgent,
    build_system_prompt,
    required_tools_for,
)
from .experiment_config import ExperimentConfig, ModelSpec
from .experiment_data import DatasetBundle, case_input_sha256, load_dataset_bundle
from .model_runtime import (
    RecordingBoundRunnable,
    RecordingChatModel,
    RequestRecorder,
    build_configured_model,
)
from .models import LiveModelConfigurationError
from .schemas import FAILED_STATUSES
from .usage_accounting import PricingTable, summarize_usage


PROJECT_ROOT = Path(__file__).resolve().parents[2]
GROUPS = ("deterministic_baseline", "alert_only", "agent_tools_only", "agent_rag")
MODEL_GROUPS = ("alert_only", "agent_tools_only", "agent_rag")
TERMINAL_SUCCESS = frozenset({"completed", "needs_review"})
RETRYABLE_FAILURE_STATUSES = frozenset(
    {"model_call_failed", "schema_validation_failed", "execution_failed", "configuration_failed"}
)
PENDING_STATUS = "pending_verification"


class ExperimentExistsError(RuntimeError):
    pass


class ExperimentConfigMismatch(RuntimeError):
    pass


class ExperimentRuntimeMismatch(RuntimeError):
    pass


class ExperimentRecoveryError(RuntimeError):
    """Resume cannot prove the request ledger is complete; refuse to resend."""

    def __init__(self, message: str, *, pending_task_ids: list[str] | None = None):
        self.pending_task_ids = list(pending_task_ids or [])
        detail = ""
        if self.pending_task_ids:
            detail = (
                f" Pending verification tasks ({len(self.pending_task_ids)}): "
                + ", ".join(self.pending_task_ids[:20])
                + (" ..." if len(self.pending_task_ids) > 20 else "")
            )
        super().__init__(message + detail)


class SimulatedInterruption(RuntimeError):
    """Raised by the deterministic interrupt/resume drill after N processed tasks."""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical_json(payload: Any) -> str:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha256(payload: str | bytes) -> str:
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _git(args: list[str]) -> str:
    try:
        completed = subprocess.run(
            ["git", *args],
            cwd=str(PROJECT_ROOT),
            # Windows can drop empty Git config values from the native
            # environment when a temporary os.environ override is restored.
            # Preserve the full mapping so resume reads the same HEAD.
            env=os.environ.copy(),
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return completed.stdout.strip() if completed.returncode == 0 else ""


@dataclass(frozen=True)
class EvaluationTask:
    task_id: str
    order: int
    group: str
    model_alias: str
    provider: str
    requested_model: str
    agent_provider: str
    round: int
    alert_id: str
    expects_model_request: bool
    use_rag: bool
    task_fingerprint: str
    prompt_sha256: str
    input_sha256: str

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _prompt_text(group: str) -> str:
    if group == "deterministic_baseline":
        return ""
    if group == "alert_only":
        return f"{ALERT_ONLY_PROMPT}\n---\n{OUTPUT_CONTRACT}"
    use_rag = group == "agent_rag"
    return (
        f"{build_system_prompt(use_rag)}\n---\n{REPAIR_PROMPT}\n---\n{OUTPUT_CONTRACT}"
    )


def prompt_hashes() -> dict[str, str]:
    return {
        group: _sha256(_prompt_text(group)) if _prompt_text(group) else "not_applicable"
        for group in GROUPS
    }


def knowledge_file_hashes() -> dict[str, str]:
    knowledge_dir = PROJECT_ROOT / "python" / "tracepilot_agent" / "knowledge"
    return {
        path.name: _file_sha256(path)
        for path in sorted(knowledge_dir.glob("*.md"))
    }


def knowledge_sha256() -> str:
    return _sha256(_canonical_json(knowledge_file_hashes()))


def implementation_hashes() -> dict[str, str]:
    files = [
        "python/tracepilot_agent/agent.py",
        "python/tracepilot_agent/models.py",
        "python/tracepilot_agent/tools.py",
        "python/tracepilot_agent/tool_context.py",
        "python/tracepilot_agent/facts.py",
        "python/tracepilot_agent/rag.py",
        "python/tracepilot_agent/schemas.py",
        "python/tracepilot_agent/evaluation.py",
        "python/tracepilot_agent/contrastive.py",
        "python/tracepilot_agent/retrieval_evaluation.py",
        "python/tracepilot_agent/annotation.py",
        "python/tracepilot_agent/answer_isolation.py",
        "python/tracepilot_agent/splits.py",
        "python/tracepilot_agent/dataset_import.py",
        "python/tracepilot_agent/boundary_diagnostics.py",
        "python/tracepilot_agent/experiment_config.py",
        "python/tracepilot_agent/experiment_data.py",
        "python/tracepilot_agent/experiment_cli.py",
        "python/tracepilot_agent/model_runtime.py",
        "python/tracepilot_agent/usage_accounting.py",
        "python/tracepilot_agent/experiment_runner.py",
        "python/tracepilot_agent/experiment_metrics.py",
        "python/tracepilot_agent/experiment_report.py",
        "python/tracepilot_agent/recompute.py",
    ]
    result: dict[str, str] = {}
    for relative in files:
        path = PROJECT_ROOT / relative
        if path.is_file():
            result[relative] = _file_sha256(path)
    return result


def environment_info() -> dict[str, Any]:
    packages = {}
    for name in (
        "fastapi",
        "httpx",
        "langchain",
        "langchain-core",
        "langchain-openai",
        "langgraph",
        "openai",
        "pydantic",
        "pytest",
        "rank-bm25",
        "uvicorn",
    ):
        try:
            packages[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            packages[name] = None
    node_version = ""
    try:
        completed = subprocess.run(
            ["node", "--version"],
            cwd=str(PROJECT_ROOT),
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
        node_version = completed.stdout.strip() if completed.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        pass
    return {
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "node_version": node_version,
        "packages": packages,
        "code_commit": _git(["rev-parse", "HEAD"]),
        "worktree_dirty_for_delivery": bool(_git(["status", "--porcelain"])),
        "generated_at": utc_now(),
        "timezone": "UTC",
    }


def build_runtime_lock(config: ExperimentConfig, bundle: DatasetBundle) -> dict[str, Any]:
    pricing_path = (
        Path(config.pricing_path).expanduser().resolve()
        if config.pricing_path
        else None
    )
    pricing_sha256 = (
        _file_sha256(pricing_path)
        if pricing_path is not None and pricing_path.is_file()
        else None
    )
    return {
        "schema_version": "tracepilot-experiment-lock/1.0",
        "config_fingerprint": config.fingerprint(),
        "code_commit": _git(["rev-parse", "HEAD"]),
        "prompt_sha256": prompt_hashes(),
        "knowledge_sha256": knowledge_sha256(),
        "knowledge_files": knowledge_file_hashes(),
        "implementation_sha256": implementation_hashes(),
        "dataset_digest": bundle.case_digest(),
        "annotation_digest": bundle.annotation_digest(),
        "pairs_digest": bundle.pairs_digest(),
        "dataset_sources": bundle.sources,
        "selected_case_ids": [case.alert.id for case in bundle.cases],
        "pricing_path": str(pricing_path) if pricing_path is not None else None,
        "pricing_sha256": pricing_sha256,
    }


def build_plan(config: ExperimentConfig, bundle: DatasetBundle) -> list[EvaluationTask]:
    tasks: list[EvaluationTask] = []
    order = 0
    prompt_hash = prompt_hashes()
    kb_hash = knowledge_sha256()
    code_commit = _git(["rev-parse", "HEAD"])
    for round_number in range(1, config.repeats + 1):
        for case in bundle.cases:
            order += 1
            task_id = "T-" + _sha256(
                f"{bundle.dataset_id}|deterministic_baseline|deterministic-baseline|{round_number}|{case.alert.id}"
            )[:16]
            fingerprint = _sha256(
                _canonical_json(
                    {
                        "config": config.fingerprint(),
                        "code_commit": code_commit,
                        "group": "deterministic_baseline",
                        "input": case_input_sha256(case),
                        "knowledge": kb_hash,
                        "prompt": prompt_hash["deterministic_baseline"],
                        "round": round_number,
                    }
                )
            )
            tasks.append(
                EvaluationTask(
                    task_id=task_id,
                    order=order,
                    group="deterministic_baseline",
                    model_alias="deterministic-baseline",
                    provider="local",
                    requested_model="deterministic-baseline",
                    agent_provider="local",
                    round=round_number,
                    alert_id=case.alert.id,
                    expects_model_request=False,
                    use_rag=False,
                    task_fingerprint=fingerprint,
                    prompt_sha256=prompt_hash["deterministic_baseline"],
                    input_sha256=case_input_sha256(case),
                )
            )
        for spec in config.models:
            for group in MODEL_GROUPS:
                for case in bundle.cases:
                    order += 1
                    task_id = "T-" + _sha256(
                        f"{bundle.dataset_id}|{group}|{spec.resolved_alias}|{round_number}|{case.alert.id}"
                    )[:16]
                    fingerprint = _sha256(
                        _canonical_json(
                            {
                                "config": config.fingerprint(),
                                "code_commit": code_commit,
                                "group": group,
                                "input": case_input_sha256(case),
                                "knowledge": kb_hash,
                                "prompt": prompt_hash[group],
                                "model": spec.runtime_fingerprint_fields(),
                                "round": round_number,
                            }
                        )
                    )
                    tasks.append(
                        EvaluationTask(
                            task_id=task_id,
                            order=order,
                            group=group,
                            model_alias=spec.resolved_alias,
                            provider=spec.provider,
                            requested_model=spec.model,
                            agent_provider="live" if spec.provider == "live" else "offline",
                            round=round_number,
                            alert_id=case.alert.id,
                            expects_model_request=True,
                            use_rag=group == "agent_rag",
                            task_fingerprint=fingerprint,
                            prompt_sha256=prompt_hash[group],
                            input_sha256=case_input_sha256(case),
                        )
                    )
    return tasks


class ExperimentJournal:
    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.RLock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(exist_ok=True)

    def append(self, event: Mapping[str, Any]) -> None:
        payload = {"journal_time": utc_now(), **dict(event)}
        line = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        with self.lock:
            with self.path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(line + "\n")
                handle.flush()
                os.fsync(handle.fileno())

    def read(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        events: list[dict[str, Any]] = []
        with self.lock:
            for line_number, line in enumerate(
                self.path.read_text(encoding="utf-8").splitlines(), start=1
            ):
                if not line.strip():
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError as error:
                    raise RuntimeError(
                        f"Corrupt journal line {line_number}; refusing to guess or re-send"
                    ) from error
                if not isinstance(item, dict):
                    raise RuntimeError(f"Journal line {line_number} is not an object")
                events.append(item)
        return events


def _task_from_started(started: Mapping[str, Any]) -> EvaluationTask | None:
    """Reconstruct a minimal task for recovered records outside the current plan."""
    try:
        return EvaluationTask(
            task_id=str(started["task_id"]),
            order=int(started.get("order") or 0),
            group=str(started["group"]),
            model_alias=str(started.get("model_alias") or ""),
            provider=str(started.get("provider") or ""),
            requested_model=str(started.get("requested_model") or ""),
            agent_provider=str(started.get("agent_provider") or ""),
            round=int(started.get("round") or 0),
            alert_id=str(started["alert_id"]),
            expects_model_request=bool(started.get("expects_model_request")),
            use_rag=bool(started.get("use_rag")),
            task_fingerprint=str(started.get("task_fingerprint") or ""),
            prompt_sha256=str(started.get("prompt_sha256") or ""),
            input_sha256=str(started.get("input_sha256") or ""),
        )
    except (KeyError, TypeError, ValueError):
        return None


class JournalAnalysis:
    def __init__(self) -> None:
        self.latest_by_task: dict[str, dict[str, Any]] = {}
        self.attempts_by_task: dict[str, list[dict[str, Any]]] = {}
        self.requests: dict[str, dict[str, Any]] = {}
        self.attempt_started: dict[tuple[str, int], dict[str, Any]] = {}
        self.task_finished: dict[tuple[str, int], dict[str, Any]] = {}

    @property
    def all_attempt_results(self) -> list[dict[str, Any]]:
        return [self.task_finished[key] for key in sorted(self.task_finished, key=lambda k: (k[0], k[1]))]

    @property
    def all_request_records(self) -> list[dict[str, Any]]:
        return list(self.requests.values())


def analyze_journal(
    events: list[dict[str, Any]],
    *,
    plan: list[EvaluationTask] | None = None,
    journal: ExperimentJournal | None = None,
    persist_reconciliation: bool = False,
) -> JournalAnalysis:
    """Merge journal events, reconciling unfinished requests as pending only."""
    plan = plan or []
    task_by_id = {task.task_id: task for task in plan}
    started_tasks: dict[tuple[str, int], dict[str, Any]] = {}
    finished_tasks: dict[tuple[str, int], dict[str, Any]] = {}
    request_started: dict[str, dict[str, Any]] = {}
    request_finished: dict[str, dict[str, Any]] = {}
    for event in events:
        kind = event.get("event")
        if kind == "task_started":
            key = (str(event.get("task_id")), int(event.get("attempt") or 0))
            started_tasks[key] = event
        elif kind == "task_finished":
            record = event.get("record")
            if isinstance(record, dict):
                finished_tasks[(str(record.get("task_id")), int(record.get("attempt") or 0))] = deepcopy(record)
        elif kind == "request_started":
            record = event.get("record")
            if isinstance(record, dict) and record.get("request_id"):
                request_started[str(record["request_id"])] = deepcopy(record)
        elif kind == "request_finished":
            record = event.get("record")
            if isinstance(record, dict) and record.get("request_id"):
                request_finished[str(record["request_id"])] = deepcopy(record)

    analysis = JournalAnalysis()
    analysis.attempt_started = started_tasks
    analysis.task_finished = finished_tasks
    # Build final request states; an unmatched started request is pending, never
    # assumed to have zero usage or re-sent.
    for request_id, started in request_started.items():
        if request_id in request_finished:
            analysis.requests[request_id] = deepcopy(request_finished[request_id])
        else:
            record = deepcopy(started)
            record.update(
                {
                    "status": PENDING_STATUS,
                    "usage_source": (
                        "simulated_missing"
                        if record.get("simulated")
                        else "missing"
                    ),
                    "usage_complete": False,
                    "input_tokens": None,
                    "output_tokens": None,
                    "total_tokens": None,
                    "cache_hit_tokens": None,
                    "cache_miss_tokens": None,
                    "reasoning_tokens": None,
                    "end_reason": "process_ended_without_request_finish",
                    "error": (
                        "request started but no finish record was found; outcome and billing unknown"
                    ),
                    "billing_status": "unknown",
                    "outcome_unknown": True,
                    "cost": {
                        "available": False,
                        "reason": "request_outcome_unknown",
                        "estimated_cost": None,
                        "cost_basis": "unknown",
                    },
                }
            )
            analysis.requests[request_id] = record
    for request_id, finished in request_finished.items():
        analysis.requests.setdefault(request_id, deepcopy(finished))

    # An unfinished model task with at least one started request is pending
    # verification. An unfinished task with no request started can be retried
    # safely (no external call was made); the stale task_started remains as
    # audit history and the next attempt gets a higher attempt number.
    for key, started in sorted(started_tasks.items(), key=lambda pair: (pair[0][0], pair[0][1])):
        if key in finished_tasks:
            continue
        task_id, attempt = key
        task_requests = [
            request
            for request in analysis.requests.values()
            if str(request.get("task_id")) == task_id and int(request.get("attempt") or 0) == attempt
        ]
        if not task_requests:
            continue
        task = task_by_id.get(task_id) or _task_from_started(started)
        if task is None:
            continue
        record = {
            "schema_version": "tracepilot-result/1.0",
            "experiment_id": str(started.get("experiment_id") or ""),
            "task_id": task_id,
            "attempt": attempt,
            "task_fingerprint": str(started.get("task_fingerprint") or task.task_fingerprint),
            "code_commit": str(started.get("code_commit") or ""),
            "config_fingerprint": str(started.get("config_fingerprint") or ""),
            "knowledge_sha256": str(started.get("knowledge_sha256") or ""),
            "prompt_sha256": str(started.get("prompt_sha256") or task.prompt_sha256),
            "input_sha256": str(started.get("input_sha256") or task.input_sha256),
            "order": task.order,
            "group": task.group,
            "model_alias": task.model_alias,
            "provider": task.provider,
            "requested_model": task.requested_model,
            "agent_provider": task.agent_provider,
            "round": task.round,
            "batch_id": f"round-{task.round}",
            "alert_id": task.alert_id,
            "run_status": PENDING_STATUS,
            "agent_status": None,
            "output": None,
            "checks": None,
            "citation_validation": None,
            "tool_calls": [],
            "tool_messages": [],
            "available_evidence_ids": [],
            "available_citation_ids": [],
            "latency_ms": None,
            "error": (
                "process ended after request start; outcome and billing are unknown; "
                "resume will skip this task unless --retry-pending is explicit"
            ),
            "requests": [deepcopy(item) for item in task_requests],
            "billing_status": "unknown",
            "request_count": len(task_requests),
            "recovered_from_inflight": True,
        }
        finished_tasks[key] = record
        analysis.task_finished[key] = record
        if persist_reconciliation and journal is not None:
            journal.append(
                {
                    "event": "task_finished",
                    "reconciled_pending": True,
                    "record": record,
                }
            )

    # Attach final request views to all finished records in memory.
    for key, record in list(finished_tasks.items()):
        task_id, attempt = key
        task_requests = [
            deepcopy(item)
            for item in analysis.requests.values()
            if str(item.get("task_id")) == task_id and int(item.get("attempt") or 0) == attempt
        ]
        record["requests"] = task_requests
        record["request_count"] = len(task_requests)
        record["billing_status"] = aggregate_billing_status(task_requests)

    for (task_id, attempt), record in finished_tasks.items():
        analysis.attempts_by_task.setdefault(task_id, []).append(record)
    for task_id, attempts in analysis.attempts_by_task.items():
        attempts.sort(key=lambda item: int(item.get("attempt") or 0))
        analysis.latest_by_task[task_id] = attempts[-1]
    return analysis


def aggregate_billing_status(requests: list[dict[str, Any]]) -> str:
    if not requests:
        return "not_applicable"
    local = [r for r in requests if r.get("usage_source") == "not_applicable_local_model"]
    simulated = [r for r in requests if r.get("simulated")]
    live = [
        r
        for r in requests
        if not r.get("simulated")
        and r.get("usage_source") != "not_applicable_local_model"
    ]
    if simulated:
        return "simulated" if all(r.get("usage_complete") for r in simulated) else "simulated_usage_unknown"
    if live:
        if any(r.get("status") == PENDING_STATUS for r in live):
            return "unknown"
        if any(not r.get("usage_complete") for r in live):
            return "unknown"
        if all((r.get("cost") or {}).get("available") for r in live):
            return "estimated"
        return "usage_known_cost_unknown"
    if local and len(local) == len(requests):
        return "not_applicable"
    return "unknown"


def _max_attempts(analysis: JournalAnalysis, task_id: str) -> int:
    values = []
    for (attempt_task, attempt), _ in analysis.attempt_started.items():
        if attempt_task == task_id:
            values.append(attempt)
    for record in analysis.attempts_by_task.get(task_id, []):
        values.append(int(record.get("attempt") or 0))
    return max(values, default=0)


def _record_from_agent_result(
    *,
    task: EvaluationTask,
    attempt: int,
    spec: ModelSpec | None,
    result: Any,
    recorder: RequestRecorder | None,
    experiment_id: str,
    error_override: str | None = None,
) -> dict[str, Any]:
    requests = deepcopy(recorder.records) if recorder is not None else []
    raw = result.model_dump(mode="json") if result is not None else {}
    run_status = "completed"
    agent_status = raw.get("status")
    if result is None:
        run_status = "configuration_failed"
        agent_status = None
    elif agent_status == "ok":
        run_status = "completed"
    elif agent_status == "needs_review":
        run_status = "needs_review"
    elif agent_status == "validation_failed":
        run_status = "schema_validation_failed"
    elif agent_status == "execution_failed":
        if recorder is not None and recorder.had_unknown_outcome:
            run_status = PENDING_STATUS
        elif recorder is not None and recorder.had_rate_limit:
            run_status = "model_call_failed"
        elif any(
            marker in str(raw.get("error") or "")
            for marker in ("LiveModelConfigurationError", "configuration", "API key", "requires")
        ):
            run_status = "model_call_failed"
        else:
            run_status = "execution_failed"
    else:
        run_status = "execution_failed"
    return {
        "schema_version": "tracepilot-result/1.0",
        "experiment_id": experiment_id,
        "task_id": task.task_id,
        "attempt": attempt,
        "task_fingerprint": task.task_fingerprint,
        "order": task.order,
        "group": task.group,
        "model_alias": task.model_alias,
        "provider": task.provider,
        "requested_model": task.requested_model,
        "agent_provider": task.agent_provider,
        "round": task.round,
        "batch_id": f"round-{task.round}",
        "alert_id": task.alert_id,
        "run_status": run_status,
        "agent_status": agent_status,
        "output": raw.get("output"),
        "checks": raw.get("checks"),
        "citation_validation": raw.get("citation_validation"),
        "tool_calls": raw.get("tool_calls", []),
        "tool_messages": raw.get("tool_messages", []),
        "available_evidence_ids": raw.get("available_evidence_ids", []),
        "available_citation_ids": raw.get("available_citation_ids", []),
        "latency_ms": raw.get("latency_ms"),
        "error": error_override or raw.get("error"),
        "requests": requests,
        "billing_status": aggregate_billing_status(requests),
        "request_count": len(requests),
        "run_id": raw.get("run_id"),
        "use_rag": bool(task.use_rag),
        "source": "evaluation_harness",
    }


def _run_attempt(
    *,
    task: EvaluationTask,
    attempt: int,
    config: ExperimentConfig,
    bundle: DatasetBundle,
    agent: InvestigationAgent,
    case: Any,
    spec: ModelSpec | None,
    pricing: PricingTable | None,
    experiment_id: str,
    journal: ExperimentJournal,
) -> tuple[dict[str, Any], RequestRecorder | None]:
    runtime_meta = {
        "code_commit": _git(["rev-parse", "HEAD"]),
        "config_fingerprint": config.fingerprint(),
        "knowledge_sha256": knowledge_sha256(),
        "prompt_sha256": task.prompt_sha256,
        "input_sha256": task.input_sha256,
    }
    journal.append(
        {
            "event": "task_started",
            "experiment_id": experiment_id,
            **task.as_dict(),
            "attempt": attempt,
            **runtime_meta,
        }
    )
    if task.group == "deterministic_baseline":
        from .evaluation import deterministic_baseline

        started = time.perf_counter()
        baseline = deterministic_baseline(case)
        record = _record_from_agent_result(
            task=task,
            attempt=attempt,
            spec=None,
            result=baseline,
            recorder=None,
            experiment_id=experiment_id,
        )
        record.update(runtime_meta)
        record["latency_ms"] = round((time.perf_counter() - started) * 1000, 2)
        journal.append({"event": "task_finished", "record": record})
        return record, None
    assert spec is not None
    recorder = RequestRecorder(
        journal=journal,
        experiment_id=experiment_id,
        task=task,
        attempt=attempt,
        spec=spec,
        pricing=pricing,
    )
    result: Any | None = None
    error_override: str | None = None
    started = time.perf_counter()
    try:
        raw_model = build_configured_model(
            spec, alert_only=task.group == "alert_only", config=config
        )
        if task.group == "alert_only":
            # run_alert_only calls .invoke directly. Wrapping the bound-capable
            # raw chat model as a Runnable keeps its public invoke processing
            # (including response_metadata.token_usage cache fields).
            model = RecordingBoundRunnable(bound=raw_model, recorder=recorder)
        else:
            model = RecordingChatModel(inner=raw_model, recorder=recorder)
        if task.group == "alert_only":
            result = agent.run_alert_only(
                task.alert_id,
                provider=task.agent_provider,  # type: ignore[arg-type]
                chat_model=model,
                model_name=task.model_alias,
            )
        else:
            result = agent.run(
                task.alert_id,
                provider=task.agent_provider,  # type: ignore[arg-type]
                use_rag=task.use_rag,
                budget_seconds=config.timeout_seconds,
                chat_model=model,
                model_name=task.model_alias,
            )
    except Exception as error:
        # Configuration/model builder failures can happen before any request.
        error_override = f"{type(error).__name__}: {error}"
    # The foreground wait has ended (success, timeout, cancellation or error).
    # Seal the request gate before finalizing the task record. If the Agent
    # worker thread is still alive after a deadline, it cannot start another
    # request or mutate the published journal.
    recorder.seal_after_agent_return()
    record = _record_from_agent_result(
        task=task,
        attempt=attempt,
        spec=spec,
        result=result,
        recorder=recorder,
        experiment_id=experiment_id,
        error_override=error_override,
    )
    record["wall_latency_ms"] = round((time.perf_counter() - started) * 1000, 2)
    record.update(runtime_meta)
    journal.append({"event": "task_finished", "record": record})
    return record, recorder


def _should_schedule(
    config: ExperimentConfig,
    task: EvaluationTask,
    latest: dict[str, Any] | None,
) -> tuple[bool, str]:
    if config.retry_task_id and config.retry_task_id != task.task_id:
        return False, "retry_task_id_not_selected"
    if latest is None:
        return True, "new"
    status = str(latest.get("run_status") or "")
    if status in TERMINAL_SUCCESS:
        return False, "already_completed"
    if status == PENDING_STATUS:
        if config.retry_pending:
            return True, "explicit_retry_pending"
        return False, "pending_verification_requires_explicit_retry"
    if status in RETRYABLE_FAILURE_STATUSES:
        if config.retry_failed:
            return True, "explicit_retry_failed"
        return False, "failed_requires_explicit_retry"
    return False, f"terminal_status:{status}"


def _resolve_experiment_dir(config: ExperimentConfig) -> Path:
    root = Path(config.output_dir).expanduser()
    if not root.is_absolute():
        root = PROJECT_ROOT / root
    return root / config.effective_experiment_id


def _validate_existing_run(
    experiment_dir: Path, config: ExperimentConfig, runtime_lock: Mapping[str, Any]
) -> None:
    config_path = experiment_dir / "config.json"
    lock_path = experiment_dir / "lock.json"
    if not config_path.is_file():
        raise ExperimentConfigMismatch(
            f"Existing experiment directory lacks config.json: {experiment_dir}"
        )
    try:
        stored_config = json.loads(config_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ExperimentConfigMismatch("Existing config.json is corrupt") from error
    if stored_config.get("config_fingerprint") != config.fingerprint():
        raise ExperimentConfigMismatch(
            "Experiment config/input/model configuration changed for an existing experiment_id. "
            "Use a new experiment_id instead of silently reusing old results."
        )
    if not lock_path.is_file():
        raise ExperimentRuntimeMismatch(
            "Existing experiment directory lacks lock.json; cannot prove prompt/knowledge/input identity"
        )
    stored_lock = json.loads(lock_path.read_text(encoding="utf-8"))
    current = json.loads(_canonical_json(dict(runtime_lock)))
    if stored_lock != current:
        changed = sorted(
            key for key in set(stored_lock) | set(current) if stored_lock.get(key) != current.get(key)
        )
        raise ExperimentRuntimeMismatch(
            "Runtime identity changed (prompt/knowledge/implementation/dataset/annotations/pricing): "
            + ", ".join(changed)
            + ". Refusing to reuse old results; use a new experiment_id."
        )


def _verify_recovery_consistency(
    *,
    experiment_dir: Path,
    config: ExperimentConfig,
    plan: list[EvaluationTask],
) -> list[dict[str, Any]]:
    """Block resume when published results cannot be backed by the request journal.

    This runs before dry-run preview too. A missing, empty or rewound journal
    cannot establish which requests were sent; nothing is resent and the
    unverified tasks are named for manual inspection.
    """
    journal_path = experiment_dir / "journal.jsonl"
    manifest_path = experiment_dir / "manifest.json"
    results_path = experiment_dir / "results.json"
    problems: list[str] = []
    pending: set[str] = set()
    events: list[dict[str, Any]] = []
    if not journal_path.is_file():
        problems.append("journal.jsonl is missing")
    else:
        try:
            events = ExperimentJournal(journal_path).read()
        except Exception as error:
            problems.append(f"journal.jsonl cannot be read: {error}")
        if not events:
            problems.append("journal.jsonl is empty")
    if manifest_path.exists() != results_path.exists():
        problems.append("manifest.json and results.json must both exist or both be absent")
    manifest: dict[str, Any] | None = None
    results: dict[str, Any] | None = None
    if manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            problems.append(f"manifest.json cannot be read: {error}")
    if results_path.is_file():
        try:
            results = json.loads(results_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            problems.append(f"results.json cannot be read: {error}")
    if manifest is not None:
        if manifest.get("experiment_id") != config.effective_experiment_id:
            problems.append("manifest experiment_id does not match the requested experiment")
        if (manifest.get("plan") or {}).get("task_count") != len(plan):
            problems.append("manifest plan task_count does not match the locked plan")
        # config.json and journal.jsonl are allowed to change on a legitimate
        # resume/retry. Every published data/report artifact must still hash.
        for name, info in (manifest.get("artifacts") or {}).items():
            if name in {"manifest.json", "config.json", "journal.jsonl"}:
                continue
            artifact = experiment_dir / name
            if not artifact.is_file():
                problems.append(f"published artifact missing: {name}")
            elif _file_sha256(artifact) != info.get("sha256"):
                problems.append(f"published artifact hash mismatch: {name}")
    if results is not None:
        planned_ids = [str(item.get("task_id")) for item in results.get("planned_tasks") or []]
        if planned_ids != [task.task_id for task in plan]:
            problems.append("results planned task IDs differ from the locked plan")
        finished: dict[tuple[str, int], dict[str, Any]] = {}
        started_requests: set[str] = set()
        for event in events:
            kind = event.get("event")
            if kind == "task_finished":
                record = event.get("record")
                if isinstance(record, dict):
                    finished[(str(record.get("task_id")), int(record.get("attempt") or 0))] = record
            elif kind == "request_started":
                record = event.get("record")
                if isinstance(record, dict) and record.get("request_id"):
                    started_requests.add(str(record["request_id"]))
        recorded_attempts: list[dict[str, Any]] = list(results.get("all_attempts") or [])
        recorded_latest: list[dict[str, Any]] = list(results.get("latest_results") or [])
        for record in [*recorded_attempts, *recorded_latest]:
            task_id = str(record.get("task_id"))
            attempt_number = int(record.get("attempt") or 0)
            key = (task_id, attempt_number)
            if key not in finished:
                pending.add(task_id)
                problems.append(
                    f"published task {task_id} attempt {attempt_number} has no matching task_finished in journal"
                )
                continue
            journal_record = finished[key]
            for field in ("run_status", "task_fingerprint", "attempt"):
                if journal_record.get(field) != record.get(field):
                    pending.add(task_id)
                    problems.append(
                        f"journal/published result mismatch for {task_id} attempt {attempt_number}: {field}"
                    )
            request_ids = {
                str(request.get("request_id"))
                for request in (record.get("requests") or [])
                if request.get("request_id")
            }
            missing_requests = sorted(request_ids - started_requests)
            if missing_requests:
                pending.add(task_id)
                problems.append(
                    f"journal lacks request_started for {len(missing_requests)} request(s) of {task_id} attempt {attempt_number}"
                )
    if problems:
        if not pending:
            if results is not None:
                pending = {
                    str(item.get("task_id") or "unknown")
                    for item in results.get("latest_results") or []
                }
            else:
                pending = set()
        # Report task IDs, never case answers, in the exception.
        if not pending:
            pending = {task.task_id for task in plan}
        raise ExperimentRecoveryError(
            "Recovery refused: cannot prove the request journal matches published results. "
            "No tasks were resent. Restore the original journal or start a new experiment_id; "
            "unverified task IDs are listed for manual inspection. "
            + " | ".join(problems[:8]),
            pending_task_ids=sorted(pending),
        )
    return events


def _count_plan_preview(
    config: ExperimentConfig, plan: list[EvaluationTask], analysis: JournalAnalysis, experiment_dir: Path
) -> dict[str, Any]:
    scheduled = 0
    skipped_success = 0
    skipped_failed = 0
    skipped_pending = 0
    preview_rows = []
    for task in plan:
        latest = analysis.latest_by_task.get(task.task_id)
        should, reason = _should_schedule(config, task, latest)
        if should:
            scheduled += 1
        elif latest and latest.get("run_status") in TERMINAL_SUCCESS:
            skipped_success += 1
        elif latest and latest.get("run_status") == PENDING_STATUS:
            skipped_pending += 1
        else:
            skipped_failed += 1
        if should:
            preview_rows.append(
                {
                    "task_id": task.task_id,
                    "group": task.group,
                    "model_alias": task.model_alias,
                    "round": task.round,
                    "alert_id": task.alert_id,
                    "attempt": _max_attempts(analysis, task.task_id) + 1,
                    "reason": reason,
                }
            )
    return {
        "experiment_id": config.effective_experiment_id,
        "experiment_dir": str(experiment_dir),
        "dry_run": True,
        "plan_count": len(plan),
        "scheduled_count": scheduled,
        "skipped_completed": skipped_success,
        "skipped_failed": skipped_failed,
        "skipped_pending_verification": skipped_pending,
        "plan_preview": preview_rows,
        "summary_by_group": {
            group: {
                "planned": sum(1 for task in plan if task.group == group),
                "scheduled": sum(1 for row in preview_rows if row["group"] == group),
            }
            for group in GROUPS
        },
    }


def run_experiment(config: ExperimentConfig) -> dict[str, Any]:
    """Run or resume one experiment. Real live calls are never made by tests/drills."""
    if config.resume and not config.experiment_id:
        raise ExperimentRecoveryError(
            "resume=true requires the original experiment_id; refusing to generate a new ID "
            "and resend work whose request ledger cannot be identified."
        )
    if not config.experiment_id:
        config = config.model_copy(update={"experiment_id": config.effective_experiment_id})
    bundle = load_dataset_bundle(config)
    plan = build_plan(config, bundle)
    runtime_lock = build_runtime_lock(config, bundle)
    experiment_id = config.effective_experiment_id
    experiment_dir = _resolve_experiment_dir(config)
    if config.resume:
        if not experiment_dir.is_dir() or not any(experiment_dir.iterdir()):
            raise ExperimentRecoveryError(
                "resume=true requires the original non-empty experiment directory; "
                f"refusing to create or rerun under {experiment_dir}. "
                "Check experiment_id/output_dir, or start a new non-resume experiment_id."
            )
    pricing = (
        PricingTable.from_file(config.pricing_path) if config.pricing_path else None
    )
    existing_nonempty = experiment_dir.exists() and any(experiment_dir.iterdir())
    if existing_nonempty:
        _validate_existing_run(experiment_dir, config, runtime_lock)
        if not config.resume and not config.dry_run:
            raise ExperimentExistsError(
                f"Experiment directory already exists: {experiment_dir}. "
                "Pass resume=true to reuse identical completed tasks, or choose a new experiment_id."
            )
        events = _verify_recovery_consistency(
            experiment_dir=experiment_dir, config=config, plan=plan
        )
        if config.resume and not config.dry_run:
            # The fingerprint excludes operational flags; keep the saved,
            # reviewable config in sync with the current resume invocation
            # after the immutable identity has been validated.
            (experiment_dir / "config.json").write_text(
                json.dumps(config.public_dict(), ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
        journal_path = experiment_dir / "journal.jsonl"
        analysis_preview = analyze_journal(events, plan=plan, persist_reconciliation=False)
        if config.dry_run:
            return _count_plan_preview(config, plan, analysis_preview, experiment_dir)
    else:
        if config.dry_run:
            return _count_plan_preview(config, plan, JournalAnalysis(), experiment_dir)
        experiment_dir.mkdir(parents=True, exist_ok=True)
        (experiment_dir / "config.json").write_text(
            json.dumps(config.public_dict(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        (experiment_dir / "lock.json").write_text(
            json.dumps(runtime_lock, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        journal_path = experiment_dir / "journal.jsonl"
        events = []
    journal = ExperimentJournal(journal_path)
    # Persist reconciliation of requests that started before a crash.
    analysis = analyze_journal(events, plan=plan, journal=journal, persist_reconciliation=True)
    scheduled_tasks: list[tuple[EvaluationTask, int, str]] = []
    skip_counts = {"completed": 0, "failed": 0, "pending": 0}
    for task in plan:
        latest = analysis.latest_by_task.get(task.task_id)
        should, reason = _should_schedule(config, task, latest)
        if should:
            scheduled_tasks.append((task, _max_attempts(analysis, task.task_id) + 1, reason))
        elif latest and latest.get("run_status") in TERMINAL_SUCCESS:
            skip_counts["completed"] += 1
        elif latest and latest.get("run_status") == PENDING_STATUS:
            skip_counts["pending"] += 1
        else:
            skip_counts["failed"] += 1
    cases_by_id = bundle.cases_by_id
    specs_by_alias = {spec.resolved_alias: spec for spec in config.models}
    # Preserve the original two public states while keeping per-request accounting.
    os.environ.setdefault("TRACEPILOT_PROVIDER", "offline")
    # The existing repository requires a file-backed dataset.  Load the
    # selected bundle's cases into the initialized agent's in-memory map so
    # ID-selected splits and custom datasets use the exact same agent path
    # without editing data files.  This happens after InvestigationAgent's
    # constructor has loaded its knowledge base.
    agent = InvestigationAgent()
    agent.repository._cases = {case.alert.id: case for case in bundle.cases}

    processed_this_run = 0
    executed_tasks = 0
    if config.concurrency == 1:
        for task, base_attempt, reason in scheduled_tasks:
            spec = specs_by_alias.get(task.model_alias)
            attempt = base_attempt
            while True:
                result, recorder = _run_attempt(
                    task=task,
                    attempt=attempt,
                    config=config,
                    bundle=bundle,
                    agent=agent,
                    case=cases_by_id[task.alert_id],
                    spec=spec,
                    pricing=pricing,
                    experiment_id=experiment_id,
                    journal=journal,
                )
                processed_this_run += 1
                # Rate-limit retries are automatic per explicit config and are
                # recorded as separate attempts with their own requests.
                if (
                    result.get("run_status") == "model_call_failed"
                    and recorder is not None
                    and recorder.had_rate_limit
                    and attempt - base_attempt < config.max_retries
                ):
                    attempt += 1
                    continue
                break
            executed_tasks += 1
            if (
                config.interrupt_after_tasks is not None
                and executed_tasks >= config.interrupt_after_tasks
            ):
                raise SimulatedInterruption(
                    f"Simulated interruption after {executed_tasks} processed task(s) this run"
                )
    else:
        # Concurrency is supported for normal runs. Each task owns its own
        # model wrapper and recorder; the journal locks each append.
        def work(item: tuple[EvaluationTask, int, str]):
            task, base_attempt, _reason = item
            spec = specs_by_alias.get(task.model_alias)
            attempt = base_attempt
            while True:
                result, recorder = _run_attempt(
                    task=task,
                    attempt=attempt,
                    config=config,
                    bundle=bundle,
                    agent=agent,
                    case=cases_by_id[task.alert_id],
                    spec=spec,
                    pricing=pricing,
                    experiment_id=experiment_id,
                    journal=journal,
                )
                if (
                    result.get("run_status") == "model_call_failed"
                    and recorder is not None
                    and recorder.had_rate_limit
                    and attempt - base_attempt < config.max_retries
                ):
                    attempt += 1
                    continue
                return result

        with ThreadPoolExecutor(max_workers=config.concurrency) as executor:
            futures = [executor.submit(work, item) for item in scheduled_tasks]
            for future in futures:
                future.result()
        executed_tasks = len(scheduled_tasks)

    # Re-read journal so the final artifacts include reconciliation and all
    # attempts/requests regardless of concurrency order.
    events = journal.read()
    analysis = analyze_journal(events, plan=plan, journal=journal, persist_reconciliation=True)
    latest_results = [
        analysis.latest_by_task[task.task_id]
        for task in plan
        if task.task_id in analysis.latest_by_task
    ]
    request_records = analysis.all_request_records
    usage = summarize_usage(
        request_records,
        pricing=pricing,
        experiment_id=experiment_id,
        triage_runs=len(plan),
        extra_metadata={
            "pricing_path": config.pricing_path,
            "note": "usage includes every attempt, including retries and failed requests",
        },
    )
    by_status = {
        status: sum(1 for row in latest_results if row.get("run_status") == status)
        for status in (
            "completed",
            "needs_review",
            "schema_validation_failed",
            "model_call_failed",
            "execution_failed",
            "configuration_failed",
            PENDING_STATUS,
        )
    }
    unfinished_tasks = [
        task.task_id
        for task in plan
        if task.task_id not in analysis.latest_by_task
    ]
    duplicate_executions = sum(
        1 for task in plan if len(analysis.attempts_by_task.get(task.task_id, [])) > 1
    )
    run_summary = {
        "experiment_id": experiment_id,
        "artifact_dir": str(experiment_dir),
        "plan_count": len(plan),
        "triage_runs_recorded": len(latest_results),
        "unstarted_task_count": len(unfinished_tasks),
        "unstarted_task_ids": unfinished_tasks,
        "completed_tasks": by_status["completed"],
        "needs_review_tasks": by_status["needs_review"],
        "schema_validation_failed_tasks": by_status["schema_validation_failed"],
        "model_call_failed_tasks": by_status["model_call_failed"],
        "execution_failed_tasks": by_status["execution_failed"],
        "configuration_failed_tasks": by_status["configuration_failed"],
        "pending_verification_tasks": by_status[PENDING_STATUS],
        "failed_tasks": (
            by_status["schema_validation_failed"]
            + by_status["model_call_failed"]
            + by_status["execution_failed"]
            + by_status["configuration_failed"]
        ),
        "attempt_records": len(analysis.all_attempt_results),
        "duplicate_execution_task_count": duplicate_executions,
        "tasks_executed_this_run": executed_tasks,
        "tasks_processed_this_run": processed_this_run,
        "skipped_completed_tasks": skip_counts["completed"],
        "skipped_failed_tasks": skip_counts["failed"],
        "skipped_pending_tasks": skip_counts["pending"],
        "request_count": len(request_records),
        "estimated_usage": usage["totals"],
        "resumed": bool(config.resume),
    }
    from .experiment_report import write_experiment_artifacts

    written = write_experiment_artifacts(
        experiment_dir=experiment_dir,
        config=config,
        bundle=bundle,
        plan=plan,
        latest_results=latest_results,
        all_attempts=analysis.all_attempt_results,
        requests=request_records,
        usage=usage,
        pricing=pricing,
        runtime_lock=runtime_lock,
        environment=environment_info(),
        run_summary=run_summary,
    )
    return {
        **run_summary,
        "artifacts": written,
    }


def print_batch_summary(result: Mapping[str, Any]) -> str:
    totals = result.get("estimated_usage") or {}
    cost = totals.get("estimated_cost_real") or {}
    sim_cost = totals.get("estimated_cost_simulated") or {}
    simulated = bool(totals.get("simulated_usage_present"))
    tokens_real = totals.get("tokens_real_known") or {}
    tokens_sim = totals.get("tokens_simulated_known") or {}
    lines = [
        f"Experiment: {result.get('experiment_id')}",
        f"Artifact directory: {result.get('artifact_dir')}",
        f"Triages planned/recorded: {result.get('plan_count')} / {result.get('triage_runs_recorded')}",
        f"Requests: {result.get('request_count')} (all attempts)",
        (
            f"Tokens (known, real provider): input={tokens_real.get('input_tokens_known')} "
            f"output={tokens_real.get('output_tokens_known')} total={tokens_real.get('total_tokens_known')}"
        ),
        (
            f"Tokens (known, simulated synthetic): input={tokens_sim.get('input_tokens_known')} "
            f"output={tokens_sim.get('output_tokens_known')} total={tokens_sim.get('total_tokens_known')}"
            + (" [SIMULATED - NOT REAL SPEND]" if simulated else "")
        ),
        (
            f"Estimated cost (token estimate, not invoice): real={cost.get('estimated_cost')} "
            f"{cost.get('currency') or ''}; simulated={sim_cost.get('estimated_cost')} "
            f"{sim_cost.get('currency') or ''}"
        ),
        (
            f"Unknown-usage requests: {totals.get('token_usage_unknown_requests')}; "
            f"not-applicable local adapter requests: {totals.get('request_count_local_not_applicable')}"
        ),
        f"Failed tasks: {result.get('failed_tasks')}",
        f"Needs review: {result.get('needs_review_tasks')}; pending verification: {result.get('pending_verification_tasks')}",
        f"Duplicate-execution tasks: {result.get('duplicate_execution_task_count')}; "
        f"completed skipped on this run: {result.get('skipped_completed_tasks')}",
    ]
    return "\n".join(lines)
