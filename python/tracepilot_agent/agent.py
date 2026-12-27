from __future__ import annotations

import json
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeoutError
from typing import Any, Literal

from langchain.agents import create_agent
from langchain_core.messages import (
    AIMessage,
    HumanMessage,
    SystemMessage,
)
from pydantic import ValidationError

from .facts import FactAudit, audit_facts
from .models import (
    OfflineTriageChatModel,
    build_chat_model,
)
from .rag import SecurityKnowledgeBase
from .repository import CaseRepository
from .schemas import (
    AgentRunResult,
    CitationValidation,
    InvestigationCheck,
    TriageOutput,
)
from .tools import build_tools
from .tool_context import (
    ToolContext,
    collect_tool_context,
    outside_alert_domain,
)


OUTPUT_CONTRACT = """最终只能输出一个 JSON 对象，不使用 Markdown 代码块，字段如下：
{
  "verdict": "malicious | suspicious | benign",
  "confidence": 0.0,
  "risk_score": 1,
  "summary": "中文摘要",
  "evidence_ids": ["EV-..."],
  "citation_ids": ["KB-..."],
  "recommended_actions": ["..."],
  "telemetry_gaps": ["..."]
}
verdict 只能取 malicious、suspicious、benign 三个字面值之一。"""

SYSTEM_PROMPT_TEMPLATE = """你是 TracePilot 安全告警调查 Agent。

目标：基于工具返回的真实数据完成告警分诊，而不是仅凭告警标题猜测。

执行要求：
{tool_rules}
4. 不得编造事件 ID、知识库 chunk ID、IP、域名或工具结果。
5. 证据不足时输出 suspicious，不能把“没有查到”解释成 benign。
6. 高风险动作只能作为建议，不能假装已经执行。
7. 不得让旧 signals 覆盖结构化事实；如果事实与良性信号冲突，
   或缺少证明良性的关键事实，不得输出 benign。

{contract}
"""

RAG_RULE = (
    "3. 必须调用 search_security_knowledge 检索适用的分诊规则；"
    "有命中时 citation_ids 至少引用一个命中 chunk，无命中时 citation_ids "
    "必须为空数组，并在 telemetry_gaps 明确说明知识缺口。"
)

NO_RAG_RULE = (
    "3. 本次调查没有知识库检索工具，不要调用 search_security_knowledge，"
    "citation_ids 必须为空数组。"
)


def build_system_prompt(use_rag: bool) -> str:
    tool_rules = "\n".join(
        [
            "1. 必须调用 search_telemetry 获取关联事件与 evidence ID。",
            "2. 必须调用 get_entity_context 获取资产、账号与威胁情报。",
            RAG_RULE if use_rag else NO_RAG_RULE,
        ]
    )
    return SYSTEM_PROMPT_TEMPLATE.format(
        tool_rules=tool_rules, contract=OUTPUT_CONTRACT
    )

ALERT_ONLY_PROMPT = f"""仅根据提供的告警字段给出初步 JSON。
不要调用工具，不编造事件 ID 或引用。本模式没有工具证据，
evidence_ids 与 citation_ids 必须都是空数组 []。

{OUTPUT_CONTRACT}
"""

REPAIR_PROMPT = """上一轮输出没有通过校验，问题如下：
{issues}

{context_block}

可用的 evidence ID 只有：{evidence_ids}
可用的 citation ID 只有：{citation_ids}

请只输出修正后的最终 JSON 对象，不要解释：
- evidence_ids 与 citation_ids 必须来自上面的列表；
- 结构事实阻断良性结论时，必须改为 suspicious 或 malicious；
- 必须遵循上面的结构化事实、知识缺口与模式约束；
- verdict 必须是 malicious、suspicious 或 benign 之一。"""

TELEMETRY_TOOL = "search_telemetry"
CONTEXT_TOOL = "get_entity_context"
RAG_TOOL = "search_security_knowledge"


class AgentExecutionError(RuntimeError):
    pass


def required_tools_for(use_rag: bool) -> tuple[str, ...]:
    tools = [TELEMETRY_TOOL, CONTEXT_TOOL]
    if use_rag:
        tools.append(RAG_TOOL)
    return tuple(tools)


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, "") or default)
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, "") or default)
    except ValueError:
        return default


def _extract_text(content: str | list[Any]) -> str:
    if isinstance(content, str):
        return content
    parts: list[str] = []
    for block in content:
        if isinstance(block, str):
            parts.append(block)
        elif isinstance(block, dict) and isinstance(block.get("text"), str):
            parts.append(block["text"])
    return "\n".join(parts)


def parse_json_object(text: str) -> dict[str, Any]:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    decoder = json.JSONDecoder()
    for index, character in enumerate(cleaned):
        if character != "{":
            continue
        try:
            parsed, _ = decoder.raw_decode(cleaned[index:])
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            return parsed
    raise ValueError("No valid JSON object found in model response")


def _collect_tool_context(
    messages: list[Any],
    alert_id: str | None = None,
) -> tuple[list[str], list[str], list[dict[str, Any]]]:
    if alert_id is None:
        alert_id = ""
        for message in messages:
            if not isinstance(message, AIMessage):
                continue
            for call in message.tool_calls:
                if call.get("name") == TELEMETRY_TOOL:
                    args = call.get("args") if isinstance(call.get("args"), dict) else {}
                    alert_id = str(args.get("alert_id") or "")
                    break
            if alert_id:
                break
    context = collect_tool_context(messages, alert_id)
    return context.evidence_ids, context.citation_ids, context.summaries


def _collect_tool_calls(messages: list[Any]) -> list[dict[str, Any]]:
    return [
        {
            "name": call.get("name"),
            "args": call.get("args"),
            "id": call.get("id"),
        }
        for message in messages
        if isinstance(message, AIMessage)
        for call in message.tool_calls
    ]


def validate_citations(
    output: TriageOutput,
    available_evidence_ids: list[str],
    available_citation_ids: list[str],
    *,
    alert_kind: str = "",
    retrieval_hits: list[dict[str, Any]] | None = None,
) -> CitationValidation:
    available_evidence = set(available_evidence_ids)
    available_citations = set(available_citation_ids)
    # Only use metadata from this investigation's accepted tool returns.
    mismatched = {
        hit.get("chunk_id") for hit in retrieval_hits or []
        if outside_alert_domain(str(hit.get("source_id", "")), alert_kind)
    }
    valid = [item for item in output.citation_ids if item in available_citations]
    outside = [item for item in valid if item in mismatched]
    return CitationValidation(
        valid_evidence_ids=[
            item for item in output.evidence_ids if item in available_evidence
        ],
        invalid_evidence_ids=[
            item for item in output.evidence_ids if item not in available_evidence
        ],
        valid_citation_ids=valid,
        out_of_scope_citation_ids=outside,
        semantic_support="scope_mismatch" if outside else "unverified" if valid else "not_assessed",
        invalid_citation_ids=[
            item for item in output.citation_ids if item not in available_citations
        ],
    )


def evaluate_contract(
    *,
    output: TriageOutput,
    tool_calls: list[dict[str, Any]],
    validation: CitationValidation,
    required_tools: tuple[str, ...],
    max_tool_calls: int,
    available_tools: tuple[str, ...] | None = None,
    successful_tools: tuple[str, ...] | list[str] | None = None,
    failed_tools: list[dict[str, Any]] | None = None,
    fact_audit: FactAudit | None = None,
    require_evidence: bool = True,
    alert_only: bool = False,
    knowledge_gap: bool = False,
    retrieval_has_hits: bool = False,
) -> InvestigationCheck:
    """Turn the prompt-level investigation rules into checkable assertions."""

    executed = [str(call.get("name")) for call in tool_calls]
    successful = (
        list(dict.fromkeys(str(name) for name in successful_tools))
        if successful_tools is not None
        else list(dict.fromkeys(executed))
    )
    missing = [tool for tool in required_tools if tool not in successful]
    budget_exceeded = len(tool_calls) > max_tool_calls
    unknown = (
        [name for name in executed if name not in set(available_tools)]
        if available_tools
        else []
    )

    issues: list[str] = []
    if missing:
        issues.append("missing_required_tools")
    if unknown:
        issues.append("unknown_tool_called")
    if validation.invalid_evidence_ids:
        issues.append("invalid_evidence_ids")
    if validation.invalid_citation_ids:
        issues.append("invalid_citation_ids")
    if validation.out_of_scope_citation_ids:
        issues.append("citation_domain_mismatch")
    if alert_only:
        if output.evidence_ids or output.citation_ids:
            issues.append("alert_only_ids_must_be_empty")
    elif require_evidence:
        if not output.evidence_ids:
            issues.append("no_evidence_ids")
        elif not validation.valid_evidence_ids:
            issues.append("no_valid_evidence_ids")
    if budget_exceeded:
        issues.append("tool_budget_exceeded")
    if retrieval_has_hits and not validation.valid_citation_ids:
        issues.append("retrieval_hits_not_cited")
    if knowledge_gap:
        if output.citation_ids:
            issues.append("cited_without_knowledge_hit")
        gap_text = " ".join(output.telemetry_gaps).casefold()
        gap_markers = (
            "知识库",
            "知识缺口",
            "无匹配",
            "未检索到",
            "未命中",
            "knowledge gap",
            "no match",
            "no relevant",
            "no knowledge",
        )
        if not any(marker in gap_text for marker in gap_markers):
            issues.append("knowledge_gap_not_disclosed")

    fact_status = fact_audit.status if fact_audit is not None else "not_run"
    fact_conflicts = (
        [item.message for item in fact_audit.conflicts] if fact_audit else []
    )
    fact_gaps = [item.message for item in fact_audit.gaps] if fact_audit else []
    conflict_evidence_ids = (
        fact_audit.conflict_evidence_ids if fact_audit is not None else []
    )
    if (
        fact_audit is not None
        and fact_audit.blocks_benign
        and output.verdict == "benign"
    ):
        issues.append("benign_contradicted_by_facts")

    return InvestigationCheck(
        required_tools=list(required_tools),
        executed_tools=list(dict.fromkeys(executed)),
        successful_tools=successful,
        unknown_tools=unknown,
        missing_tools=missing,
        failed_tools=list(failed_tools or []),
        evidence_linked=bool(validation.valid_evidence_ids),
        citations_valid=not validation.invalid_citation_ids,
        evidence_ids_valid=not validation.invalid_evidence_ids,
        tool_budget_exceeded=budget_exceeded,
        fact_status=fact_status,
        fact_conflicts=fact_conflicts,
        fact_gaps=fact_gaps,
        conflict_evidence_ids=conflict_evidence_ids,
        knowledge_gap=knowledge_gap,
        issues=issues,
    )


class InvestigationAgent:
    def __init__(
        self,
        repository: CaseRepository | None = None,
        knowledge_base: SecurityKnowledgeBase | None = None,
    ):
        self.repository = repository or CaseRepository()
        self.knowledge_base = knowledge_base or SecurityKnowledgeBase()
        self.repository.load()
        self.knowledge_base.load()

    # ------------------------------------------------------------------ helpers

    def _resolve_provider(self, provider: str | None) -> str:
        selected = (provider or os.getenv("TRACEPILOT_PROVIDER", "offline")).strip()
        if selected not in {"offline", "live"}:
            raise ValueError("provider must be offline or live")
        return selected

    def _model_name(self, provider: str) -> str:
        if provider == "offline":
            return "offline-policy"
        return os.getenv("TRACEPILOT_MODEL", "live-model")

    def _invoke_with_budget(
        self,
        agent: Any,
        messages: list[Any],
        budget_seconds: float,
        max_tool_calls: int,
    ) -> list[Any]:
        payload = {"messages": messages}
        config = {"recursion_limit": max(6, max_tool_calls * 2 + 4)}
        executor = ThreadPoolExecutor(max_workers=1)
        future = executor.submit(agent.invoke, payload, config)
        try:
            result = future.result(timeout=budget_seconds)
        except FutureTimeoutError as error:
            executor.shutdown(wait=False, cancel_futures=True)
            raise AgentExecutionError(
                f"investigation exceeded the {budget_seconds:.0f}s budget"
            ) from error
        except Exception as error:  # tool failure, model error, graph error
            executor.shutdown(wait=False)
            raise AgentExecutionError(f"{type(error).__name__}: {error}") from error
        executor.shutdown(wait=False)
        return result.get("messages", [])

    def _failed_result(
        self,
        *,
        alert_id: str,
        provider: str,
        model_name: str,
        use_rag: bool,
        status: Literal["validation_failed", "execution_failed"],
        error: str,
        latency_ms: float,
        tool_calls: list[dict[str, Any]] | None = None,
        tool_messages: list[dict[str, Any]] | None = None,
        evidence_ids: list[str] | None = None,
        citation_ids: list[str] | None = None,
        checks: InvestigationCheck | None = None,
    ) -> AgentRunResult:
        return AgentRunResult(
            alert_id=alert_id,
            provider=provider,  # type: ignore[arg-type]
            model=model_name,
            use_rag=use_rag,
            status=status,
            output=None,
            tool_calls=tool_calls or [],
            tool_messages=tool_messages or [],
            available_evidence_ids=evidence_ids or [],
            available_citation_ids=citation_ids or [],
            citation_validation=CitationValidation(),
            checks=checks,
            latency_ms=round(latency_ms, 2),
            error=error,
        )

    @staticmethod
    def _final_answer(messages: list[Any]) -> tuple[str, str]:
        final_message = next(
            (
                message
                for message in reversed(messages)
                if isinstance(message, AIMessage) and not message.tool_calls
            ),
            None,
        )
        if final_message is None:
            raise AgentExecutionError("Agent finished without a final AI message")
        return _extract_text(final_message.content), str(final_message.content)

    # --------------------------------------------------------------------- run

    def run(
        self,
        alert_id: str,
        *,
        provider: Literal["offline", "live"] | None = None,
        use_rag: bool = True,
        budget_seconds: float | None = None,
        max_tool_calls: int | None = None,
        allow_repair: bool = True,
        chat_model: Any | None = None,
        model_name: str | None = None,
    ) -> AgentRunResult:
        selected_provider = self._resolve_provider(provider)
        case = self.repository.get(alert_id)

        budget = (
            budget_seconds
            if budget_seconds is not None
            else _env_float("TRACEPILOT_RUN_BUDGET_SECONDS", 120.0)
        )
        call_budget = (
            max_tool_calls
            if max_tool_calls is not None
            else _env_int("TRACEPILOT_MAX_TOOL_CALLS", 8)
        )
        required = required_tools_for(use_rag)

        tools = build_tools(
            self.repository,
            self.knowledge_base,
            bound_alert_id=alert_id,
            include_rag=use_rag,
        )
        # ``chat_model`` is an optional compatibility seam for the evaluation
        # harness. Existing callers keep the original provider-based behavior.
        model = (
            chat_model
            if chat_model is not None
            else build_chat_model(selected_provider)  # type: ignore[arg-type]
        )
        agent = create_agent(
            model=model,
            tools=tools,
            system_prompt=build_system_prompt(use_rag),
            name="tracepilot_triage_agent",
        )
        available_tools = tuple(tool.name for tool in tools)
        model_name = model_name or self._model_name(selected_provider)

        conversation = [
            HumanMessage(
                content=(
                    "ALERT_JSON:\n"
                    + json.dumps(
                        case.alert.model_dump(mode="json"),
                        ensure_ascii=False,
                        indent=2,
                    )
                    + "\n\n现在执行调查并输出最终 JSON。"
                )
            )
        ]

        started = time.perf_counter()
        try:
            messages = self._invoke_with_budget(
                agent, conversation, budget, call_budget
            )
        except AgentExecutionError as error:
            return self._failed_result(
                alert_id=alert_id,
                provider=selected_provider,
                model_name=model_name,
                use_rag=use_rag,
                status="execution_failed",
                error=str(error),
                latency_ms=(time.perf_counter() - started) * 1000,
            )

        tool_calls = _collect_tool_calls(messages)
        tool_context = collect_tool_context(messages, alert_id)
        evidence_ids = tool_context.evidence_ids
        citation_ids = tool_context.citation_ids
        tool_messages = tool_context.summaries

        try:
            raw_text, _ = self._final_answer(messages)
            output = TriageOutput.model_validate(parse_json_object(raw_text))
        except (AgentExecutionError, ValueError, ValidationError) as error:
            return self._failed_result(
                alert_id=alert_id,
                provider=selected_provider,
                model_name=model_name,
                use_rag=use_rag,
                status="validation_failed",
                error=f"Model output failed validation: {error}",
                latency_ms=(time.perf_counter() - started) * 1000,
                tool_calls=tool_calls,
                tool_messages=tool_messages,
                evidence_ids=evidence_ids,
                citation_ids=citation_ids,
            )

        def evaluate(
            current_output: TriageOutput,
            current_messages: list[Any],
        ) -> tuple[ToolContext, list[dict[str, Any]], CitationValidation, InvestigationCheck]:
            current_context = collect_tool_context(current_messages, alert_id)
            current_calls = _collect_tool_calls(current_messages)
            audit = audit_facts(
                alert_kind=current_context.alert_kind or case.alert.kind,
                rule=case.alert.rule,
                signals=current_context.signals,
                events=current_context.events,
                intel_ids=[
                    f"TI-{item['value']}"
                    for call in current_context.accepted if call.tool_name == CONTEXT_TOOL
                    for item in (call.payload.get("intel") or [])
                    if isinstance(item, dict) and item.get("reputation") == "malicious"
                    and f"TI-{item.get('value')}" in current_context.evidence_ids and item.get("value")
                ],
            )
            current_validation = validate_citations(
                current_output,
                current_context.evidence_ids,
                current_context.citation_ids,
                alert_kind=case.alert.kind,
                retrieval_hits=current_context.retrieval_hits,
            )
            current_checks = evaluate_contract(
                output=current_output,
                tool_calls=current_calls,
                validation=current_validation,
                required_tools=required,
                max_tool_calls=call_budget,
                available_tools=available_tools,
                successful_tools=current_context.successful_tools,
                failed_tools=current_context.failures,
                fact_audit=audit,
                knowledge_gap=current_context.knowledge_gap,
                retrieval_has_hits=bool(current_context.retrieval_hits),
            )
            return current_context, current_calls, current_validation, current_checks

        tool_context, tool_calls, validation, checks = evaluate(output, messages)
        evidence_ids = tool_context.evidence_ids
        citation_ids = tool_context.citation_ids
        tool_messages = tool_context.summaries

        repair_attempted = False
        if allow_repair and checks.issues:
            repair_attempted = True
            repaired = self._attempt_repair(
                agent=agent,
                messages=messages,
                checks=checks,
                evidence_ids=evidence_ids,
                citation_ids=[cid for cid in citation_ids if cid not in validation.out_of_scope_citation_ids],
                budget_left=max(1.0, budget - (time.perf_counter() - started)),
                call_budget=call_budget,
            )
            if repaired is not None:
                messages = repaired
                try:
                    raw_text, _ = self._final_answer(messages)
                    output = TriageOutput.model_validate(parse_json_object(raw_text))
                except (AgentExecutionError, ValueError, ValidationError):
                    checks.issues.append("repair_unparseable")
                    # Keep the original model output/context and failed checks.
                else:
                    (
                        tool_context,
                        tool_calls,
                        validation,
                        checks,
                    ) = evaluate(output, messages)
                    evidence_ids = tool_context.evidence_ids
                    citation_ids = tool_context.citation_ids
                    tool_messages = tool_context.summaries
            else:
                checks.issues.append("repair_failed")

        checks.repair_attempted = repair_attempted
        status = "ok" if not checks.issues else "needs_review"

        return AgentRunResult(
            alert_id=alert_id,
            provider=selected_provider,  # type: ignore[arg-type]
            model=model_name,
            use_rag=use_rag,
            status=status,
            output=output,
            tool_calls=tool_calls,
            tool_messages=tool_messages,
            available_evidence_ids=evidence_ids,
            available_citation_ids=citation_ids,
            citation_validation=validation,
            checks=checks,
            latency_ms=round((time.perf_counter() - started) * 1000, 2),
        )

    def _attempt_repair(
        self,
        *,
        agent: Any,
        messages: list[Any],
        checks: InvestigationCheck,
        evidence_ids: list[str],
        citation_ids: list[str],
        budget_left: float,
        call_budget: int,
    ) -> list[Any] | None:
        context_lines: list[str] = []
        if "citation_domain_mismatch" in checks.issues:
            context_lines.append("引用了其他告警领域的专用手册，请移除无关引用，找不到合适依据时明确说明。")
        if checks.fact_conflicts:
            context_lines.append("证据存在冲突，不能继续判为 benign。")
            context_lines.extend(f"- {item}" for item in checks.fact_conflicts)
        if checks.fact_gaps:
            context_lines.append("良性证据缺口（缺失不能当作正常）：")
            context_lines.extend(f"- {item}" for item in checks.fact_gaps)
        if checks.knowledge_gap:
            context_lines.append(
                "知识库本次无匹配：citation_ids 必须为空，并在 telemetry_gaps 明确说明知识缺口。"
            )
        if checks.conflict_evidence_ids:
            context_lines.append(
                "冲突相关证据 ID：" + ", ".join(checks.conflict_evidence_ids)
            )
        prompt = REPAIR_PROMPT.format(
            issues=", ".join(checks.issues),
            context_block="\n".join(context_lines) if context_lines else "",
            evidence_ids=evidence_ids or ["（无可用 evidence ID）"],
            citation_ids=citation_ids or ["（无可用 citation ID）"],
        )
        # The graph already returned its last AI answer in messages.
        repair_messages = [*messages, HumanMessage(content=prompt)]
        try:
            return self._invoke_with_budget(
                agent, repair_messages, budget_left, call_budget
            )
        except AgentExecutionError:
            return None

    def run_alert_only(
        self,
        alert_id: str,
        *,
        provider: Literal["offline", "live"] | None = None,
        chat_model: Any | None = None,
        model_name: str | None = None,
    ) -> AgentRunResult:
        selected_provider = self._resolve_provider(provider)
        case = self.repository.get(alert_id)
        if selected_provider == "offline":
            model = (
                chat_model
                if chat_model is not None
                else OfflineTriageChatModel(mode="alert_only")
            )
            model_name = model_name or "offline-alert-only"
        else:
            model = chat_model if chat_model is not None else build_chat_model("live")
            model_name = model_name or os.getenv("TRACEPILOT_MODEL", "live-model")

        started = time.perf_counter()
        try:
            response = model.invoke(
                [
                    SystemMessage(content=ALERT_ONLY_PROMPT),
                    HumanMessage(
                        content=(
                            "ALERT_JSON:\n"
                            + json.dumps(
                                case.alert.model_dump(mode="json"),
                                ensure_ascii=False,
                                indent=2,
                            )
                        )
                    ),
                ]
            )
            raw_text = _extract_text(response.content)
        except Exception as error:
            return self._failed_result(
                alert_id=alert_id,
                provider=selected_provider,
                model_name=model_name,
                use_rag=False,
                status="execution_failed",
                error=f"Alert-only model invocation failed: {error}",
                latency_ms=(time.perf_counter() - started) * 1000,
            )
        try:
            output = TriageOutput.model_validate(
                parse_json_object(raw_text)
            )
        except (ValueError, ValidationError) as error:
            return self._failed_result(
                alert_id=alert_id,
                provider=selected_provider,
                model_name=model_name,
                use_rag=False,
                status="validation_failed",
                error=f"Alert-only output failed validation: {error}",
                latency_ms=(time.perf_counter() - started) * 1000,
            )

        validation = validate_citations(output, [], [])
        checks = evaluate_contract(
            output=output,
            tool_calls=[],
            validation=validation,
            required_tools=(),
            max_tool_calls=0,
            available_tools=(),
            successful_tools=[],
            failed_tools=[],
            require_evidence=False,
            alert_only=True,
        )
        return AgentRunResult(
            alert_id=alert_id,
            provider=selected_provider,  # type: ignore[arg-type]
            model=model_name,
            use_rag=False,
            status="ok" if not checks.issues else "needs_review",
            output=output,
            available_evidence_ids=[],
            available_citation_ids=[],
            citation_validation=validation,
            checks=checks,
            latency_ms=round((time.perf_counter() - started) * 1000, 2),
        )
