"""Bind tool requests to successful, same-alert tool results.

Only accepted payloads may contribute evidence IDs, retrieval hits, or fact
context. Rejected results stay in the trace with a machine-readable reason but
never enter the citable set.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import json
from typing import Any, Iterable

from langchain_core.messages import AIMessage, ToolMessage

TELEMETRY_TOOL = "search_telemetry"
CONTEXT_TOOL = "get_entity_context"
RAG_TOOL = "search_security_knowledge"
KNOWN_TOOLS = frozenset({TELEMETRY_TOOL, CONTEXT_TOOL, RAG_TOOL})
ALERT_SCOPED_TOOLS = frozenset({TELEMETRY_TOOL, CONTEXT_TOOL})
PLAYBOOK_DOMAINS = {
    "IDENTITY-PLAYBOOK": "identity",
    "ENDPOINT-PLAYBOOK": "endpoint",
    "DATA-TRANSFER-PLAYBOOK": "data",
}


def outside_alert_domain(source_id: str, alert_kind: str) -> bool:
    """Flag known mismatches only. Shared policies and unknown sources prove no semantics."""
    domain = PLAYBOOK_DOMAINS.get(source_id)
    return domain is not None and bool(alert_kind) and domain != alert_kind


ERROR_STATUSES = frozenset({"error", "failed", "failure", "timeout", "timed_out"})


def message_text(content: str | list[Any]) -> str:
    if isinstance(content, str):
        return content
    parts: list[str] = []
    for block in content:
        if isinstance(block, str):
            parts.append(block)
        elif isinstance(block, dict) and isinstance(block.get("text"), str):
            parts.append(block["text"])
    return "\n".join(parts)


def _error_payload(payload: dict[str, Any]) -> str | None:
    if payload.get("ok") is False:
        return str(payload.get("error") or payload.get("detail") or "ok=false")
    if payload.get("error") not in (None, "", False):
        return str(payload.get("error"))
    status = str(payload.get("status") or "").strip().lower()
    if status in ERROR_STATUSES:
        return f"status={status}"
    return None


def _payload_shape_error(tool_name: str, payload: dict[str, Any]) -> str | None:
    if tool_name == TELEMETRY_TOOL:
        if not isinstance(payload.get("events"), list):
            return "search_telemetry result lacks an events list"
        if not isinstance(payload.get("evidence_ids"), list):
            return "search_telemetry result lacks an evidence_ids list"
    elif tool_name == CONTEXT_TOOL:
        if not isinstance(payload.get("evidence_ids"), list):
            return "get_entity_context result lacks an evidence_ids list"
    elif tool_name == RAG_TOOL:
        if not isinstance(payload.get("results"), list):
            return "search_security_knowledge result lacks a results list"
    return None


def _parse_tool_message(message: ToolMessage) -> tuple[dict[str, Any] | None, str | None]:
    status = str(getattr(message, "status", "success") or "success").lower()
    if status in ERROR_STATUSES:
        return None, f"tool_error_status:{status}"
    text = message_text(message.content)
    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return None, "tool_result_parse_error"
    if not isinstance(parsed, dict):
        return None, "tool_result_not_object"
    error = _error_payload(parsed)
    if error:
        return parsed, f"tool_error_payload:{error}"
    return parsed, None


@dataclass
class AcceptedToolCall:
    tool_name: str
    tool_call_id: str
    args: dict[str, Any]
    payload: dict[str, Any]


@dataclass
class ToolContext:
    evidence_ids: list[str] = field(default_factory=list)
    citation_ids: list[str] = field(default_factory=list)
    retrieval_hits: list[dict[str, Any]] = field(default_factory=list)
    signals: list[str] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    alert_kind: str = ""
    accepted: list[AcceptedToolCall] = field(default_factory=list)
    summaries: list[dict[str, Any]] = field(default_factory=list)
    failures: list[dict[str, Any]] = field(default_factory=list)
    successful_tools: list[str] = field(default_factory=list)
    retrieval_attempted: bool = False
    retrieval_succeeded: bool = False

    @property
    def knowledge_gap(self) -> bool:
        return self.retrieval_succeeded and not self.citation_ids


def collect_tool_context(messages: list[Any], alert_id: str) -> ToolContext:
    context = ToolContext()
    calls: dict[str, dict[str, Any]] = {}
    duplicate_call_ids: set[str] = set()
    for message in messages:
        if not isinstance(message, AIMessage):
            continue
        for raw_call in message.tool_calls:
            call_id = str(raw_call.get("id") or "")
            if not call_id:
                continue
            normalized = {
                "name": str(raw_call.get("name") or ""),
                "args": raw_call.get("args") if isinstance(raw_call.get("args"), dict) else {},
                "id": call_id,
            }
            if call_id in calls:
                duplicate_call_ids.add(call_id)
            else:
                calls[call_id] = normalized

    if any(call["name"] == RAG_TOOL for call in calls.values()):
        context.retrieval_attempted = True

    seen_result_ids: set[str] = set()
    seen_evidence: set[str] = set()
    seen_citations: set[str] = set()
    seen_events: set[str] = set()
    signals: list[str] = []
    successful_tools: list[str] = []

    def reject(
        call_id: str,
        tool_name: str,
        reason: str,
    ) -> None:
        context.failures.append(
            {
                "tool_call_id": call_id,
                "tool_name": tool_name,
                "reason": reason,
                "detail": reason,
            }
        )
        context.summaries.append(
            {
                "tool_call_id": call_id,
                "tool_name": tool_name,
                "result": {},
                "accepted": False,
                "rejection": reason,
            }
        )

    for message in messages:
        if not isinstance(message, ToolMessage):
            continue
        call_id = str(message.tool_call_id or "")
        tool_name = str(message.name or "")
        call = calls.get(call_id)
        if call is None:
            reject(call_id, tool_name, "orphan_tool_result")
            continue
        if call_id in duplicate_call_ids:
            reject(call_id, tool_name, "ambiguous_tool_call_id")
            continue
        if call_id in seen_result_ids:
            reject(call_id, tool_name, "duplicate_tool_result")
            continue
        seen_result_ids.add(call_id)
        expected_name = call["name"]
        if tool_name and tool_name != expected_name:
            reject(call_id, tool_name, "tool_name_mismatch")
            continue
        tool_name = expected_name
        if tool_name not in KNOWN_TOOLS:
            reject(call_id, tool_name, "unknown_tool")
            continue
        if tool_name in ALERT_SCOPED_TOOLS:
            requested_alert = str(call["args"].get("alert_id") or "")
            if requested_alert != alert_id:
                reject(call_id, tool_name, "alert_id_mismatch")
                continue
        payload, parse_error = _parse_tool_message(message)
        if parse_error:
            reject(call_id, tool_name, parse_error)
            continue
        assert payload is not None
        if tool_name in ALERT_SCOPED_TOOLS:
            # Older tool traces can lack an explicit response ID. When present,
            # both the envelope and nested alert must agree with the request.
            alert = payload.get("alert")
            if ("alert_id" in payload and payload["alert_id"] != alert_id) or (
                "alert" in payload and (
                    not isinstance(alert, dict) or alert.get("id") != alert_id
                )
            ):
                reject(call_id, tool_name, "alert_id_mismatch")
                continue
        shape_error = _payload_shape_error(tool_name, payload)
        if shape_error:
            reject(call_id, tool_name, "invalid_tool_payload")
            context.failures[-1]["detail"] = shape_error
            continue

        accepted = AcceptedToolCall(
            tool_name=tool_name,
            tool_call_id=call_id,
            args=call["args"],
            payload=payload,
        )
        context.accepted.append(accepted)
        context.summaries.append(
            {
                "tool_call_id": call_id,
                "tool_name": tool_name,
                "result": payload,
                "accepted": True,
                "rejection": None,
            }
        )
        if tool_name not in successful_tools:
            successful_tools.append(tool_name)
        if tool_name == TELEMETRY_TOOL:
            for raw_id in payload.get("evidence_ids", []):
                item = str(raw_id)
                if item not in seen_evidence:
                    seen_evidence.add(item)
                    context.evidence_ids.append(item)
            signals.extend(str(item) for item in payload.get("event_signals", []))
            for event in payload.get("events", []):
                if not isinstance(event, dict):
                    continue
                event_id = str(event.get("id") or "")
                if event_id and event_id not in seen_events:
                    seen_events.add(event_id)
                    context.events.append(event)
            alert = payload.get("alert")
            if isinstance(alert, dict) and alert.get("kind") and not context.alert_kind:
                context.alert_kind = str(alert["kind"])
        elif tool_name == CONTEXT_TOOL:
            for raw_id in payload.get("evidence_ids", []):
                item = str(raw_id)
                if item not in seen_evidence:
                    seen_evidence.add(item)
                    context.evidence_ids.append(item)
            signals.extend(str(item) for item in payload.get("context_signals", []))
        elif tool_name == RAG_TOOL:
            context.retrieval_succeeded = True
            query = str(payload.get("query") or call["args"].get("query") or "")
            for result in payload.get("results", []):
                if not isinstance(result, dict) or not result.get("chunk_id"):
                    continue
                chunk_id = str(result["chunk_id"])
                hit = {
                    **result,
                    "query": query,
                    "tool_call_id": call_id,
                }
                context.retrieval_hits.append(hit)
                if chunk_id not in seen_citations:
                    seen_citations.add(chunk_id)
                    context.citation_ids.append(chunk_id)

    context.signals = list(dict.fromkeys(signals))
    context.successful_tools = successful_tools
    for call_id, call in calls.items():
        if call_id not in seen_result_ids:
            context.failures.append(
                {
                    "tool_call_id": call_id,
                    "tool_name": call["name"],
                    "reason": "missing_tool_result",
                    "detail": "No ToolMessage matched this tool_call_id",
                }
            )
    return context


def context_fact_inputs(context: ToolContext) -> tuple[list[dict[str, Any]], list[str], str]:
    return context.events, context.signals, context.alert_kind
