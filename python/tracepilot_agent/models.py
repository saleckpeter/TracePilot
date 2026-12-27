from __future__ import annotations

import json
import os
from typing import Any, Literal

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import (
    AIMessage,
    BaseMessage,
    HumanMessage,
    ToolMessage,
)
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.tools import BaseTool
from langchain_openai import ChatOpenAI

from .facts import FactAudit, audit_facts
from .tool_context import outside_alert_domain


class LiveModelConfigurationError(RuntimeError):
    pass


class OfflineTriageChatModel(BaseChatModel):
    """A deterministic LangChain chat model for contract tests and offline runs."""

    mode: Literal["agent", "alert_only"] = "agent"
    bound_tool_names: list[str] = []

    @property
    def _llm_type(self) -> str:
        return f"tracepilot-offline-{self.mode}"

    def bind_tools(self, tools: list[BaseTool], **kwargs: Any):
        del kwargs
        return self.model_copy(
            update={"bound_tool_names": [tool.name for tool in tools]}
        )

    def _generate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: Any = None,
        **kwargs: Any,
    ) -> ChatResult:
        del stop, run_manager, kwargs
        # Repair prompts follow the original alert and do not repeat ALERT_JSON.
        human_message = next(
            (
                message
                for message in messages
                if isinstance(message, HumanMessage)
                and _message_text(message.content).startswith("ALERT_JSON:")
            ),
            None,
        )
        if human_message is None:
            raise ValueError("OfflineTriageChatModel requires a HumanMessage")

        alert = _extract_alert(human_message.content)
        if self.mode == "alert_only":
            response = AIMessage(content=json.dumps(_alert_only_output(alert)))
            return ChatResult(generations=[ChatGeneration(message=response)])

        tool_messages = [
            message for message in messages if isinstance(message, ToolMessage)
        ]
        if not tool_messages:
            response = AIMessage(
                content="",
                tool_calls=_initial_tool_calls(alert, self.bound_tool_names),
            )
            return ChatResult(generations=[ChatGeneration(message=response)])

        response = AIMessage(
            content=json.dumps(
                _agent_output(alert, self.bound_tool_names, tool_messages),
                ensure_ascii=False,
            )
        )
        return ChatResult(generations=[ChatGeneration(message=response)])


def build_chat_model(
    provider: Literal["offline", "live"],
) -> BaseChatModel | ChatOpenAI:
    if provider == "offline":
        return OfflineTriageChatModel()

    model_name = os.getenv("TRACEPILOT_MODEL", "").strip()
    api_key = (
        os.getenv("TRACEPILOT_API_KEY", "").strip()
        or os.getenv("OPENAI_API_KEY", "").strip()
    )
    base_url = os.getenv("TRACEPILOT_BASE_URL", "").strip() or None

    if not model_name:
        raise LiveModelConfigurationError(
            "Live mode requires TRACEPILOT_MODEL."
        )
    if not api_key:
        raise LiveModelConfigurationError(
            "Live mode requires TRACEPILOT_API_KEY or OPENAI_API_KEY."
        )

    return ChatOpenAI(
        model=model_name,
        api_key=api_key,
        base_url=base_url,
        temperature=0,
        timeout=float(os.getenv("TRACEPILOT_TIMEOUT_SECONDS", "60")),
        max_retries=int(os.getenv("TRACEPILOT_MAX_RETRIES", "1")),
        use_responses_api=False,
    )


def _extract_alert(content: str | list[Any]) -> dict[str, Any]:
    text = _message_text(content)
    marker = "ALERT_JSON:"
    if marker not in text:
        raise ValueError("Human message does not contain ALERT_JSON")
    payload = text.split(marker, 1)[1].strip()
    decoder = json.JSONDecoder()
    alert, _ = decoder.raw_decode(payload)
    return alert


def _message_text(content: str | list[Any]) -> str:
    if isinstance(content, str):
        return content
    parts: list[str] = []
    for block in content:
        if isinstance(block, str):
            parts.append(block)
        elif isinstance(block, dict) and isinstance(block.get("text"), str):
            parts.append(block["text"])
    return "\n".join(parts)


def _initial_tool_calls(
    alert: dict[str, Any], bound_tool_names: list[str]
) -> list[dict[str, Any]]:
    alert_id = str(alert["id"])
    query = f"{alert.get('kind', '')} {alert.get('title', '')} 分诊 调查规则"
    requested = [
        ("search_telemetry", {"alert_id": alert_id}),
        ("get_entity_context", {"alert_id": alert_id}),
        ("search_security_knowledge", {"query": query, "top_k": 3}),
    ]
    return [
        {
            "name": name,
            "args": args,
            "id": f"offline-call-{index}",
            "type": "tool_call",
        }
        for index, (name, args) in enumerate(
            (item for item in requested if item[0] in bound_tool_names),
            start=1,
        )
    ]


def _parse_tool_payload(message: ToolMessage) -> dict[str, Any]:
    if str(getattr(message, "status", "success") or "success").lower() != "success":
        return {}
    try:
        payload = json.loads(_message_text(message.content))
    except (json.JSONDecodeError, TypeError):
        return {}
    if not isinstance(payload, dict) or payload.get("ok") is False:
        return {}
    if payload.get("error") not in (None, "", False):
        return {}
    return payload


def _collect_tool_data(
    tool_messages: list[ToolMessage],
) -> tuple[set[str], list[dict[str, Any]], list[str], list[dict[str, Any]], str]:
    evidence_ids: set[str] = set()
    citations: list[dict[str, Any]] = []
    signals: list[str] = []
    events: dict[str, dict[str, Any]] = {}
    alert_kind = ""

    for message in tool_messages:
        payload = _parse_tool_payload(message)
        if not payload:
            continue
        evidence_ids.update(str(item) for item in payload.get("evidence_ids", []))
        signals.extend(str(item) for item in payload.get("event_signals", []))
        signals.extend(str(item) for item in payload.get("context_signals", []))
        for event in payload.get("events", []):
            if isinstance(event, dict) and event.get("id"):
                events.setdefault(str(event["id"]), event)
        alert = payload.get("alert")
        if isinstance(alert, dict) and alert.get("kind"):
            alert_kind = str(alert["kind"])
        for result in payload.get("results", []):
            if isinstance(result, dict):
                citations.append(result)

    return (
        evidence_ids,
        citations,
        list(dict.fromkeys(signals)),
        list(events.values()),
        alert_kind,
    )


def _risk_score(
    severity: str, signals: list[str], fact_audit: FactAudit | None = None
) -> int:
    severity_base = {
        "critical": 58,
        "high": 44,
        "medium": 30,
        "low": 16,
    }
    weights = {
        "malicious_ioc": 28,
        "malicious_hash": 28,
        "suspicious_process_chain": 16,
        "persistence": 10,
        "sensitive_asset": 8,
        "successful_legacy_auth": 14,
        "many_failures": 8,
        "periodic_beaconing": 14,
        "impossible_travel": 12,
        "sensitive_data_transfer": 12,
        "corporate_vpn": -22,
        "mfa_success": -4,
        "approved_automation": -18,
        "signed_process": -4,
        "trusted_destination": -8,
    }
    score = severity_base.get(severity, 20)
    effective = list(signals)
    if "malicious_ioc" in effective and "malicious_hash" in effective:
        effective.remove("malicious_hash")
    for signal in effective:
        score += weights.get(signal, 0)
    if fact_audit is not None and fact_audit.blocks_benign:
        # A blocking fact cannot be offset by benign-context bonuses.
        score = max(score, severity_base.get(severity, 20))
    return max(1, min(99, score))


def _decide(signals: list[str], fact_audit: FactAudit | None = None) -> str:
    signal_set = set(signals)
    malicious_context = {
        "suspicious_process_chain",
        "persistence",
        "successful_legacy_auth",
    }
    if "malicious_hash" in signal_set:
        return "malicious"
    if "malicious_ioc" in signal_set and signal_set & malicious_context:
        return "malicious"
    facts_allow_benign = fact_audit is None or fact_audit.benign_allowed
    if facts_allow_benign and {
        "approved_automation",
        "signed_process",
        "trusted_destination",
    }.issubset(signal_set):
        return "benign"
    if facts_allow_benign and {"corporate_vpn", "mfa_success"}.issubset(signal_set) and (
        "malicious_ioc" not in signal_set
    ):
        return "benign"
    return "suspicious"


def _agent_output(
    alert: dict[str, Any],
    bound_tool_names: list[str],
    tool_messages: list[ToolMessage],
) -> dict[str, Any]:
    evidence_ids, citations, signals, events, alert_kind = _collect_tool_data(
        tool_messages
    )
    fact_audit = audit_facts(
        alert_kind=alert_kind or str(alert.get("kind", "")),
        rule=str(alert.get("rule", "")),
        signals=signals,
        events=events,
    )
    verdict = _decide(signals, fact_audit)
    risk_score = _risk_score(
        str(alert.get("severity", "medium")), signals, fact_audit
    )
    confidence = {
        "malicious": 0.95,
        "benign": 0.9,
        "suspicious": 0.72,
    }[verdict]
    citation_ids = [
        item["chunk_id"] for item in citations
        if item.get("chunk_id") and not outside_alert_domain(
            item.get("source_id", ""), alert_kind or str(alert.get("kind", ""))
        )
    ][:2]
    summary = {
        "malicious": "工具证据支持恶意活动，存在可追溯的攻击行为和高风险上下文。",
        "benign": "现有证据能够解释异常，批准流程、可信上下文和正常行为相互支持。",
        "suspicious": "存在值得升级调查的异常，但当前证据不足以确认恶意或关闭为误报。",
    }[verdict]
    if fact_audit.blocks_benign and verdict == "suspicious":
        summary += " 结构化事实核查：" + fact_audit.summary()
    recommended_actions = {
        "malicious": [
            "立即人工复核并限制受影响实体",
            "保全终端、身份和网络证据",
            "检索相关 IOC 并轮换受影响凭据",
        ],
        "benign": [
            "记录误报原因",
            "根据本次上下文评估检测规则",
        ],
        "suspicious": [
            "升级人工调查",
            "补充身份、终端或数据访问证据",
            "在结论明确前避免自动关闭",
        ],
    }[verdict]
    telemetry_gaps = []
    rag_bound = "search_security_knowledge" in bound_tool_names
    rag_attempted = any(
        getattr(message, "name", None) == "search_security_knowledge"
        for message in tool_messages
    )
    if not rag_bound:
        telemetry_gaps.append("未启用知识库检索")
    elif not rag_attempted:
        telemetry_gaps.append("未检索安全知识库")
    elif not citations:
        telemetry_gaps.append("知识库检索无匹配，未引用知识片段（知识缺口）")
    return {
        "verdict": verdict,
        "confidence": confidence,
        "risk_score": risk_score,
        "summary": summary,
        "evidence_ids": sorted(evidence_ids),
        "citation_ids": citation_ids,
        "recommended_actions": recommended_actions,
        "telemetry_gaps": telemetry_gaps,
    }


def _alert_only_output(alert: dict[str, Any]) -> dict[str, Any]:
    severity = str(alert.get("severity", "medium"))
    verdict = (
        "malicious"
        if severity in {"critical", "high"}
        else "suspicious"
        if severity == "medium"
        else "benign"
    )
    risk_score = {"critical": 78, "high": 66, "medium": 45, "low": 20}[severity]
    return {
        "verdict": verdict,
        "confidence": 0.55,
        "risk_score": risk_score,
        "summary": "仅根据告警标题和严重度形成的初步判断。",
        "evidence_ids": [],
        "citation_ids": [],
        "recommended_actions": ["仅凭告警字段不足以完成分诊，需要进一步调查。"],
        "telemetry_gaps": ["未调用遥测工具", "未检索安全知识库"],
    }
