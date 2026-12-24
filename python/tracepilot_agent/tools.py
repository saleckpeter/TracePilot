from __future__ import annotations

import json
from typing import Any

from langchain_core.tools import BaseTool, tool

from .rag import SecurityKnowledgeBase
from .repository import CaseRepository
from .schemas import CaseRecord


def _json(data: dict[str, Any]) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2)


def _event_signals(case: CaseRecord) -> list[str]:
    signals: list[str] = []
    for event in case.events:
        signals.extend(str(item) for item in event.details.get("signals", []))
    return list(dict.fromkeys(signals))


def _context_signals(case: CaseRecord) -> list[str]:
    signals: list[str] = []
    if case.asset:
        signals.extend(case.asset.signals)
    if case.user_context and case.user_context.privileged:
        signals.append("sensitive_asset")
    if any(item.reputation == "malicious" for item in case.intel):
        signals.append("malicious_ioc")
    return list(dict.fromkeys(signals))


def _entity_evidence_ids(case: CaseRecord) -> list[str]:
    evidence_ids: list[str] = []
    if case.asset:
        evidence_ids.append(f"ASSET-{case.asset.hostname}")
    if case.user_context:
        evidence_ids.append(f"USER-{case.alert.entity.user}")
    evidence_ids.extend(f"TI-{item.value}" for item in case.intel)
    return evidence_ids


def evidence_ids_for_case(case: CaseRecord) -> list[str]:
    return [event.id for event in case.events] + _entity_evidence_ids(case)


def build_tools(
    repository: CaseRepository,
    knowledge_base: SecurityKnowledgeBase,
    *,
    include_rag: bool = True,
    bound_alert_id: str | None = None,
) -> list[BaseTool]:
    def scoped_case(alert_id: str) -> CaseRecord | None:
        # This scope is supplied by the application, never by the model.
        if bound_alert_id is not None and alert_id != bound_alert_id:
            return None
        case = repository.get(alert_id)
        return case if case.alert.id == alert_id else None

    @tool("search_telemetry")
    def search_telemetry(alert_id: str) -> str:
        """Search correlated security telemetry for one alert by its alert_id."""
        case = scoped_case(alert_id)
        if case is None:
            return _json({"ok": False, "error": "alert_id_mismatch"})
        payload = {
            "alert": case.alert.model_dump(mode="json"),
            "events": [event.model_dump(mode="json") for event in case.events],
            "event_signals": _event_signals(case),
            "evidence_ids": [event.id for event in case.events],
        }
        return _json(payload)

    @tool("get_entity_context")
    def get_entity_context(alert_id: str) -> str:
        """Get asset, user, threat intelligence and related alert context."""
        case = scoped_case(alert_id)
        if case is None:
            return _json({"ok": False, "error": "alert_id_mismatch"})
        payload = {
            "alert_id": case.alert.id,
            "asset": case.asset.model_dump(mode="json") if case.asset else None,
            "user_context": (
                case.user_context.model_dump(mode="json")
                if case.user_context
                else None
            ),
            "intel": [item.model_dump(mode="json") for item in case.intel],
            "related_alerts": [
                item.model_dump(mode="json") for item in case.related_alerts
            ],
            "context_signals": _context_signals(case),
            "evidence_ids": _entity_evidence_ids(case),
        }
        return _json(payload)

    tools: list[BaseTool] = [search_telemetry, get_entity_context]

    if include_rag:

        @tool("search_security_knowledge")
        def search_security_knowledge(query: str, top_k: int = 3) -> str:
            """Retrieve cited security triage policy and investigation guidance."""
            hits = knowledge_base.search(query, top_k=top_k)
            payload = {
                "query": query,
                "results": [hit.model_dump(mode="json") for hit in hits],
                "citation_ids": [hit.chunk_id for hit in hits],
                "matched": bool(hits),
                "knowledge_gap": (
                    None
                    if hits
                    else "知识库未检索到匹配内容；不得强行引用，请在 telemetry_gaps 中说明知识缺口。"
                ),
            }
            return _json(payload)

        tools.append(search_security_knowledge)

    return tools
