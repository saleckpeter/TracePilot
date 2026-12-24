from __future__ import annotations

import json
import time

import pytest
from langchain_core.messages import AIMessage, ToolMessage

from tracepilot_agent.agent import (
    AgentExecutionError,
    InvestigationAgent,
    evaluate_contract,
)
from tracepilot_agent.schemas import CitationValidation, TriageOutput


def _output(**overrides) -> TriageOutput:
    payload = {
        "verdict": "malicious",
        "confidence": 0.9,
        "risk_score": 80,
        "summary": "测试",
        "evidence_ids": ["EV-1"],
        "citation_ids": ["KB-1"],
        "recommended_actions": [],
        "telemetry_gaps": [],
    }
    payload.update(overrides)
    return TriageOutput.model_validate(payload)


def _tool_calls(*names: str) -> list[dict]:
    return [{"name": name, "args": {}, "id": f"call-{index}"} for index, name in enumerate(names)]


def test_contract_accepts_complete_investigation() -> None:
    check = evaluate_contract(
        output=_output(),
        tool_calls=_tool_calls(
            "search_telemetry", "get_entity_context", "search_security_knowledge"
        ),
        validation=CitationValidation(
            valid_evidence_ids=["EV-1"], valid_citation_ids=["KB-1"]
        ),
        required_tools=(
            "search_telemetry",
            "get_entity_context",
            "search_security_knowledge",
        ),
        max_tool_calls=8,
    )
    assert check.issues == []
    assert check.missing_tools == []
    assert check.evidence_linked is True


def test_contract_flags_missing_required_tool() -> None:
    check = evaluate_contract(
        output=_output(),
        tool_calls=_tool_calls("search_telemetry"),
        validation=CitationValidation(valid_evidence_ids=["EV-1"]),
        required_tools=("search_telemetry", "get_entity_context"),
        max_tool_calls=8,
    )
    assert "missing_required_tools" in check.issues
    assert check.missing_tools == ["get_entity_context"]


def test_contract_flags_fabricated_ids() -> None:
    check = evaluate_contract(
        output=_output(citation_ids=["KB-FAKE"]),
        tool_calls=_tool_calls("search_telemetry", "get_entity_context"),
        validation=CitationValidation(
            valid_evidence_ids=["EV-1"],
            invalid_citation_ids=["KB-FAKE"],
        ),
        required_tools=("search_telemetry", "get_entity_context"),
        max_tool_calls=8,
    )
    assert "invalid_citation_ids" in check.issues
    assert check.citations_valid is False


def test_contract_flags_tool_budget_overrun() -> None:
    check = evaluate_contract(
        output=_output(),
        tool_calls=_tool_calls(*["search_telemetry"] * 5),
        validation=CitationValidation(valid_evidence_ids=["EV-1"]),
        required_tools=("search_telemetry",),
        max_tool_calls=3,
    )
    assert "tool_budget_exceeded" in check.issues
    assert check.tool_budget_exceeded is True


def _messages(final_text: str) -> list:
    calls = [
        {"name": "search_telemetry", "args": {"alert_id": "ALT-PY-001"}, "id": "c1"},
        {"name": "get_entity_context", "args": {"alert_id": "ALT-PY-001"}, "id": "c2"},
        {
            "name": "search_security_knowledge",
            "args": {"query": "powershell"},
            "id": "c3",
        },
    ]
    return [
        AIMessage(content="", tool_calls=calls),
        ToolMessage(
            content=json.dumps({"evidence_ids": ["EV-1"]}),
            tool_call_id="c1",
            name="search_telemetry",
        ),
        ToolMessage(
            content=json.dumps({"evidence_ids": ["EV-1"]}),
            tool_call_id="c2",
            name="get_entity_context",
        ),
        ToolMessage(
            content=json.dumps({"results": [{"chunk_id": "KB-1"}]}),
            tool_call_id="c3",
            name="search_security_knowledge",
        ),
        AIMessage(
            content=json.dumps(
                {
                    "verdict": "malicious",
                    "confidence": 0.9,
                    "risk_score": 80,
                    "summary": "测试",
                    "evidence_ids": ["EV-1"],
                    "citation_ids": ["KB-FAKE"],
                    "recommended_actions": [],
                    "telemetry_gaps": [],
                }
            )
        ),
    ]


def test_agent_marks_needs_review_when_repair_cannot_fix_ids(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = _messages("")

    def fake_invoke(self, agent, messages, budget, max_calls):
        return fake

    monkeypatch.setattr(InvestigationAgent, "_invoke_with_budget", fake_invoke)
    result = InvestigationAgent().run("ALT-PY-001", provider="offline")

    assert result.status == "needs_review"
    assert result.checks is not None
    assert result.checks.repair_attempted is True
    assert "invalid_citation_ids" in result.checks.issues
    assert result.output is not None


def test_agent_returns_execution_failed_instead_of_raising(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(self, agent, messages, budget, max_calls):
        raise AgentExecutionError("tool backend unavailable")

    monkeypatch.setattr(InvestigationAgent, "_invoke_with_budget", boom)
    result = InvestigationAgent().run("ALT-PY-001", provider="offline")

    assert result.status == "execution_failed"
    assert result.output is None
    assert "tool backend unavailable" in (result.error or "")


def test_invoke_respects_total_budget() -> None:
    class SlowAgent:
        def invoke(self, payload, config):
            time.sleep(0.4)
            return {"messages": []}

    agent = InvestigationAgent()
    started = time.perf_counter()
    with pytest.raises(AgentExecutionError, match="budget"):
        agent._invoke_with_budget(SlowAgent(), [], 0.05, 8)
    assert time.perf_counter() - started < 0.35


def test_agent_marks_validation_failed_on_bad_json(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def bad_output(self, agent, messages, budget, max_calls):
        return [AIMessage(content="这不是 JSON")]

    monkeypatch.setattr(InvestigationAgent, "_invoke_with_budget", bad_output)
    result = InvestigationAgent().run("ALT-PY-001", provider="offline")

    assert result.status == "validation_failed"
    assert result.output is None


def test_contract_flags_call_to_unavailable_tool() -> None:
    check = evaluate_contract(
        output=_output(),
        tool_calls=_tool_calls(
            "search_telemetry", "get_entity_context", "search_security_knowledge"
        ),
        validation=CitationValidation(valid_evidence_ids=["EV-1"]),
        required_tools=("search_telemetry", "get_entity_context"),
        max_tool_calls=8,
        available_tools=("search_telemetry", "get_entity_context"),
    )
    assert "unknown_tool_called" in check.issues
    assert check.unknown_tools == ["search_security_knowledge"]


def test_prompt_adapts_to_available_tools() -> None:
    from tracepilot_agent.agent import build_system_prompt

    with_rag = build_system_prompt(True)
    without_rag = build_system_prompt(False)

    assert "必须调用 search_security_knowledge" in with_rag
    assert "不要调用 search_security_knowledge" in without_rag
    assert "citation_ids 必须为空数组" in without_rag
