"""Runtime model adapters for offline evaluation, simulation and future live use.

The real LangChain/LangGraph investigation path is reused.  ``RecordingChatModel``
is a transparent wrapper that records each outbound request and its reported
usage; it does not alter prompts or decision logic.  ``SimulatedTriageChatModel``
is an explicitly synthetic model used only for offline harness drills.
"""

from __future__ import annotations

import copy
import json
import os
import threading
import time
from typing import Any, Literal

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_openai import ChatOpenAI
from pydantic import Field

from .agent import parse_json_object
from .experiment_config import ExperimentConfig, ModelSpec
from .models import LiveModelConfigurationError, OfflineTriageChatModel
from .tool_context import message_text
from .usage_accounting import PricingTable, estimate_request_cost, extract_usage_from_message


def _text_content(message: BaseMessage) -> str:
    return message_text(message.content)


class SimulatedTriageChatModel(OfflineTriageChatModel):
    """Deterministic synthetic model with clearly synthetic usage metadata.

    This is not evidence of any real LLM's quality.  It exists so the evaluation
    harness can exercise multiple models, tool loops, repairs and resume logic
    without network access or paid API calls.
    """

    alias: str = "simulated"
    behavior: Literal["offline", "always_suspicious"] = "offline"
    usage_style: Literal["complete", "with_cache_reasoning", "missing"] = "complete"

    def _generate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: Any = None,
        **kwargs: Any,
    ) -> ChatResult:
        result = super()._generate(
            messages, stop=stop, run_manager=run_manager, **kwargs
        )
        if not result.generations:
            return result
        generation = result.generations[0]
        message = generation.message
        content_text = _text_content(message)
        if self.behavior == "always_suspicious" and not getattr(message, "tool_calls", None):
            try:
                payload = parse_json_object(content_text)
            except ValueError:
                payload = None
            if isinstance(payload, dict):
                payload["verdict"] = "suspicious"
                content_text = json.dumps(payload, ensure_ascii=False)
                message = message.model_copy(update={"content": content_text})
        response_metadata = dict(getattr(message, "response_metadata", {}) or {})
        response_metadata.update(
            {
                "model_name": f"simulated:{self.alias}",
                "finish_reason": "tool_calls" if getattr(message, "tool_calls", None) else "stop",
            }
        )
        update: dict[str, Any] = {"response_metadata": response_metadata}
        if self.usage_style != "missing":
            prompt_text = "\n".join(
                f"{getattr(item, 'type', 'message')}:{_text_content(item)}:"
                f"{json.dumps(getattr(item, 'tool_calls', None) or [], ensure_ascii=False)}"
                for item in messages
            )
            input_tokens = max(1, len(prompt_text) // 4 + 16)
            output_tokens = max(1, len(content_text) // 4 + 4)
            usage_metadata: dict[str, Any] = {
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
                "total_tokens": input_tokens + output_tokens,
            }
            if self.usage_style == "with_cache_reasoning":
                usage_metadata["input_token_details"] = {"cache_read": input_tokens // 3}
                usage_metadata["output_token_details"] = {"reasoning_tokens": output_tokens // 2}
            update["usage_metadata"] = usage_metadata
        message = message.model_copy(update=update)
        return ChatResult(generations=[ChatGeneration(message=message)])


class RecordingChatModel(BaseChatModel):
    """Transparent BaseChatModel wrapper that journals each model request."""

    inner: Any = Field(exclude=True)
    recorder: Any = Field(exclude=True)

    @property
    def _llm_type(self) -> str:
        return "tracepilot-recording-wrapper"

    def bind_tools(self, tools: Any, **kwargs: Any) -> "RecordingChatModel":
        bound = self.inner.bind_tools(tools, **kwargs)
        # OpenAI-compatible ChatOpenAI.bind_tools returns a RunnableBinding
        # whose .kwargs carry the serialized tool definitions. Calling only
        # its delegated private _generate would bypass those bound kwargs and
        # silently send zero tools. Preserve the real bound runnable instead.
        if hasattr(bound, "bound") and hasattr(bound, "kwargs"):
            return RecordingBoundRunnable(bound=bound, recorder=self.recorder)  # type: ignore[return-value]
        return RecordingChatModel(inner=bound, recorder=self.recorder)

    def _generate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: Any = None,
        **kwargs: Any,
    ) -> ChatResult:
        self.recorder.start_request()
        started = time.perf_counter()
        try:
            result = self.inner._generate(
                messages, stop=stop, run_manager=run_manager, **kwargs
            )
        except Exception as error:
            self.recorder.finish_error(error, (time.perf_counter() - started) * 1000)
            raise
        except BaseException:
            # KeyboardInterrupt/SystemExit simulate a process dying after the
            # request started.  Leave the started journal record unmatched so
            # resume marks it pending_verification rather than re-sending.
            raise
        self.recorder.finish_result(result, (time.perf_counter() - started) * 1000)
        return result


class RecordingBoundRunnable:
    """Instrument a LangChain RunnableBinding without dropping bound kwargs."""

    def __init__(self, *, bound: Any, recorder: Any):
        self.bound = bound
        self.recorder = recorder

    def invoke(self, input: Any, config: Any = None, **kwargs: Any) -> Any:
        self.recorder.start_request()
        started = time.perf_counter()
        try:
            message = self.bound.invoke(input, config=config, **kwargs)
        except Exception as error:
            self.recorder.finish_error(error, (time.perf_counter() - started) * 1000)
            raise
        except BaseException:
            # Leave the started record unmatched, exactly like the direct
            # wrapper path, so resume marks the outcome pending verification.
            raise
        self.recorder.finish_message(message, (time.perf_counter() - started) * 1000)
        return message

    async def ainvoke(self, input: Any, config: Any = None, **kwargs: Any) -> Any:
        # The experiment harness is synchronous. Keep an explicit failure for
        # async callers rather than silently skipping request accounting.
        raise NotImplementedError("RecordingBoundRunnable only supports synchronous invoke")


def build_configured_model(
    spec: ModelSpec,
    *,
    alert_only: bool,
    config: ExperimentConfig,
) -> BaseChatModel:
    """Build an uninstrumented model, refusing incompatible config explicitly."""
    mode = "alert_only" if alert_only else "agent"
    if spec.provider == "offline":
        return OfflineTriageChatModel(mode=mode)  # type: ignore[arg-type]
    if spec.provider == "simulated":
        return SimulatedTriageChatModel(
            mode=mode,  # type: ignore[arg-type]
            alias=spec.resolved_alias,
            behavior=spec.simulation_behavior,
            usage_style=spec.simulation_usage,
        )
    if spec.provider == "live":
        api_key = os.getenv(spec.api_key_env, "").strip()
        if not api_key and spec.api_key_env == "TRACEPILOT_API_KEY":
            # Read the fallback name only for the default key variable.  The
            # value itself is never logged or persisted.
            api_key = os.getenv("OPENAI_API_KEY", "").strip()
        if not api_key:
            raise LiveModelConfigurationError(
                f"Live provider needs an API key in environment variable {spec.api_key_env}."
            )
        base_url = (
            spec.base_url
            or os.getenv("TRACEPILOT_BASE_URL", "").strip()
            or None
        )
        extra_body: dict[str, Any] | None = None
        if spec.thinking_mode != "default":
            # OpenAI-compatible providers that expose a thinking toggle accept
            # this object.  No live call is made by this task; the setting is
            # always recorded in config and manifest so an incompatible
            # endpoint fails loudly rather than being treated as default.
            extra_body = {"thinking": {"type": spec.thinking_mode}}
        kwargs: dict[str, Any] = {
            "model": spec.model,
            "api_key": api_key,
            "base_url": base_url,
            "temperature": spec.temperature,
            "timeout": config.timeout_seconds,
            "max_retries": 0,  # runner-visible retries are recorded per request
            "use_responses_api": False,
            "extra_body": extra_body,
        }
        if spec.top_p is not None:
            kwargs["top_p"] = spec.top_p
        if spec.seed is not None:
            kwargs["seed"] = spec.seed
        if config.max_output_tokens is not None:
            kwargs["max_tokens"] = config.max_output_tokens
        return ChatOpenAI(**kwargs)
    raise ValueError(f"Unsupported provider: {spec.provider}")


class RequestRecorder:
    """Capture one task attempt's per-request usage and timing into the journal."""

    def __init__(
        self,
        *,
        journal: Any,
        experiment_id: str,
        task: Any,
        attempt: int,
        spec: ModelSpec,
        pricing: PricingTable | None,
    ):
        self.journal = journal
        self.experiment_id = experiment_id
        self.task = task
        self.attempt = attempt
        self.spec = spec
        self.pricing = pricing
        self.records: list[dict[str, Any]] = []
        self._active: dict[str, Any] | None = None
        self._active_started_perf: float | None = None
        self.request_count = 0
        self.had_unknown_outcome = False
        self.had_rate_limit = False
        self._lock = threading.RLock()
        self._cancelled = threading.Event()

    class RequestCancelled(RuntimeError):
        """The task deadline/abort closed its request gate."""

    def is_cancelled(self) -> bool:
        return self._cancelled.is_set()

    def seal_after_agent_return(self) -> bool:
        """Close this task's request gate as soon as the foreground wait ends.

        A timed-out Agent graph may still be alive in its worker thread. This
        seal blocks any *new* request and marks an already in-flight request as
        unknown; a late response is archived separately, never appended to the
        already-publishable ledger.
        """
        with self._lock:
            self._cancelled.set()
            if self._active is not None:
                self.had_unknown_outcome = True
                return True
            return False

    def _append_late(self, record: dict[str, Any]) -> None:
        """Archive late completion/error without mutating the published journal."""
        path = self.journal.path.with_name("late_requests.jsonl")
        payload = dict(record)
        payload["late_archived_at"] = _utc_now()
        payload["late_only"] = True
        payload["published_ledger_mutated"] = False
        line = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        with self.journal.lock:
            with path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(line + "\n")
                handle.flush()
                os.fsync(handle.fileno())

    @property
    def provider_label(self) -> str:
        return self.spec.provider

    def start_request(self) -> dict[str, Any]:
        with self._lock:
            if self._cancelled.is_set():
                raise self.RequestCancelled("task deadline/abort closed the request gate")
            if self._active is not None:
                raise RuntimeError("Nested model requests are not supported in one task recorder")
            self.request_count += 1
            request_id = f"{self.task.task_id}:a{self.attempt}:r{self.request_count}"
            started_at = _utc_now()
            record: dict[str, Any] = {
            "request_id": request_id,
            "experiment_id": self.experiment_id,
            "task_id": self.task.task_id,
            "attempt": self.attempt,
            "request_index": self.request_count,
            "group": self.task.group,
            "model_alias": self.spec.resolved_alias,
            "provider": self.spec.provider,
            "requested_model": self.spec.model,
            "round": self.task.round,
            "batch_id": f"round-{self.task.round}",
            "alert_id": self.task.alert_id,
            "simulated": self.spec.provider == "simulated",
            "started_at": started_at,
            "timezone": "UTC",
            "status": "started",
            "duration_ms": None,
            "finish_reason": None,
            "end_reason": None,
            "usage_source": "pending",
            "usage_complete": False,
            "input_tokens": None,
            "output_tokens": None,
            "total_tokens": None,
            "cache_hit_tokens": None,
            "cache_miss_tokens": None,
            "reasoning_tokens": None,
            "raw_usage": {},
            "usage_notes": [],
            "total_tokens_derived": False,
            "reasoning_is_subset_of_output": False,
            "provider_usage_source": None,
            "failure_kind": None,
            "retryable": False,
            "outcome_unknown": False,
            "error": None,
            "billing_status": "pending",
            "cost": {
                "available": False,
                "reason": "request_pending",
                "estimated_cost": None,
                "cost_basis": "pending",
            },
            }
            self._active = record
            self._active_started_perf = time.perf_counter()
            self.records.append(record)
            self.journal.append({"event": "request_started", "record": record})
            return record

    def _finish(
        self, record: dict[str, Any], duration_ms: float, *, publish: bool = True
    ) -> dict[str, Any]:
        record["duration_ms"] = round(max(0.0, duration_ms), 3)
        started_at = record.get("started_at")
        try:
            from datetime import datetime
            at = datetime.fromisoformat(str(started_at)) if started_at else datetime.now().astimezone()
        except ValueError:
            from datetime import datetime, timezone
            at = datetime.now(timezone.utc)
        record["cost"] = estimate_request_cost(
            record,
            model=record["requested_model"],
            at=at,
            pricing=self.pricing,
        )
        if not record.get("simulated") and record.get("usage_source") == "not_applicable_local_model":
            record["billing_status"] = "not_applicable"
        elif record.get("simulated"):
            record["billing_status"] = (
                "simulated"
                if record.get("usage_complete")
                else "simulated_usage_unknown"
            )
        elif record.get("usage_complete") and record.get("cost", {}).get("available"):
            record["billing_status"] = "estimated"
        elif record.get("usage_complete"):
            record["billing_status"] = "known_usage_no_price"
        else:
            record["billing_status"] = "unknown"
        if publish:
            self.journal.append({"event": "request_finished", "record": record})
        else:
            self._append_late(record)
        self._active = None
        self._active_started_perf = None
        return record

    def finish_result(self, result: ChatResult, duration_ms: float) -> dict[str, Any]:
        message = result.generations[0].message if result.generations else None
        return self.finish_message(message, duration_ms)

    def finish_message(self, message: Any, duration_ms: float) -> dict[str, Any]:
        with self._lock:
            if self._active is None:
                if self._cancelled.is_set():
                    return {"request_id": None, "late_only": True}
                raise RuntimeError("finish_message called without a started request")
            publish = not self._cancelled.is_set()
            record = self._active if publish else copy.deepcopy(self._active)
            if not publish:
                record["late_only"] = True
            usage = (
                extract_usage_from_message(message)
                if message is not None
                else {
                    "input_tokens": None,
                    "output_tokens": None,
                    "total_tokens": None,
                    "cache_hit_tokens": None,
                    "cache_miss_tokens": None,
                    "reasoning_tokens": None,
                    "raw_usage": {},
                    "usage_source": "missing",
                    "usage_complete": False,
                    "usage_notes": ["provider returned no generations"],
                    "total_tokens_derived": False,
                    "reasoning_is_subset_of_output": False,
                }
            )
            if self.spec.provider == "offline":
                usage = {
                    "input_tokens": None,
                    "output_tokens": None,
                    "total_tokens": None,
                    "cache_hit_tokens": None,
                    "cache_miss_tokens": None,
                    "reasoning_tokens": None,
                    "raw_usage": {},
                    "usage_source": "not_applicable_local_model",
                    "usage_complete": False,
                    "usage_notes": [
                        "deterministic local model consumes no provider tokens; not counted as unknown billable usage"
                    ],
                    "total_tokens_derived": False,
                    "reasoning_is_subset_of_output": False,
                }
            record.update(usage)
            record["provider_usage_source"] = usage.get("usage_source")
            if self.spec.provider == "simulated":
                record["usage_source"] = (
                    "simulated" if usage.get("usage_complete") else "simulated_missing"
                )
            response_meta = getattr(message, "response_metadata", {}) if message else {}
            finish_reason = (
                response_meta.get("finish_reason")
                if isinstance(response_meta, dict)
                else None
            )
            if finish_reason is None and message is not None:
                finish_reason = "tool_calls" if getattr(message, "tool_calls", None) else "stop"
            record["finish_reason"] = finish_reason
            record["end_reason"] = finish_reason
            record["status"] = "completed"
            return self._finish(record, duration_ms, publish=publish)

    def finish_error(self, error: Exception, duration_ms: float) -> dict[str, Any]:
        with self._lock:
            if self._active is None:
                if self._cancelled.is_set():
                    return {"request_id": None, "late_only": True}
                raise RuntimeError("finish_error called without a started request")
            publish = not self._cancelled.is_set()
            record = self._active if publish else copy.deepcopy(self._active)
            if not publish:
                record["late_only"] = True
            name = type(error).__name__
            text = str(error)
            lowered = f"{name} {text}".casefold()
            if (
                name.casefold() in {"ratelimiterror", "toomanyrequests"}
                or "rate limit" in lowered
                or "rate_limit" in lowered
                or "429" in lowered
                or "too many requests" in lowered
            ):
                status = "failed_rejected"
                failure_kind = "rate_limit"
                retryable = True
                outcome_unknown = False
                self.had_rate_limit = True
            elif (
                "timeout" in lowered
                or "timed out" in lowered
                or name.casefold() in {"timeouterror", "apitimeouterror"}
                or "connection" in lowered
                or "reset by peer" in lowered
                or "service unavailable" in lowered
                or "502" in lowered
                or "503" in lowered
                or "504" in lowered
            ):
                status = "failed_outcome_unknown"
                failure_kind = "timeout_or_transport"
                retryable = False
                outcome_unknown = True
                self.had_unknown_outcome = True
            else:
                status = "failed"
                failure_kind = "model_call_failed"
                retryable = False
                outcome_unknown = False
            record.update(
                {
                "status": status,
                "failure_kind": failure_kind,
                "retryable": retryable,
                "outcome_unknown": outcome_unknown,
                "error": redact_error(text),
                "usage_source": (
                    "simulated_missing"
                    if self.spec.provider == "simulated"
                    else (
                        "not_applicable_local_model"
                        if self.spec.provider == "offline"
                        else "missing"
                    )
                ),
                "usage_complete": False,
                "input_tokens": None,
                "output_tokens": None,
                "total_tokens": None,
                "cache_hit_tokens": None,
                "cache_miss_tokens": None,
                "reasoning_tokens": None,
                "raw_usage": {},
                "finish_reason": None,
                "end_reason": "exception",
                "usage_notes": ["request failed; token usage was not available and is not zero-filled"],
                }
            )
            return self._finish(record, duration_ms, publish=publish)


def redact_error(text: str) -> str:
    import re

    cleaned = re.sub(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]+", "Bearer [REDACTED]", text)
    cleaned = re.sub(r"\bsk-[A-Za-z0-9_-]{8,}\b", "sk-[REDACTED]", cleaned)
    cleaned = re.sub(r"(?i)(api[_-]?key\s*[=:]\s*)[^\s,;]+", r"\1[REDACTED]", cleaned)
    return cleaned[:1000]


def _utc_now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()
