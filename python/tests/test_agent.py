from __future__ import annotations

import json

import pytest

from tracepilot_agent.agent import InvestigationAgent
from tracepilot_agent.models import LiveModelConfigurationError, build_chat_model


@pytest.fixture(scope="module")
def investigation_agent() -> InvestigationAgent:
    return InvestigationAgent()


def test_repository_loads_benchmark(investigation_agent: InvestigationAgent) -> None:
    cases = investigation_agent.repository.list()
    assert len(cases) == 12
    assert len({case.alert.id for case in cases}) == len(cases)
    assert all(case.ground_truth.verdict for case in cases)


def test_rag_returns_cited_security_policy(
    investigation_agent: InvestigationAgent,
) -> None:
    hits = investigation_agent.knowledge_base.search(
        "管理员账号旧协议认证成功 密码喷洒", top_k=3
    )
    assert hits
    assert all(hit.chunk_id.startswith("KB-") for hit in hits)
    assert any("旧协议" in hit.content or "账号" in hit.content for hit in hits)


def test_offline_agent_executes_three_tools_and_validates_ids(
    investigation_agent: InvestigationAgent,
) -> None:
    result = investigation_agent.run("ALT-PY-001", provider="offline")

    assert result.output.verdict == "malicious"
    assert len(result.tool_calls) == 3
    assert {call["name"] for call in result.tool_calls} == {
        "search_telemetry",
        "get_entity_context",
        "search_security_knowledge",
    }
    assert result.output.evidence_ids
    assert result.output.citation_ids
    assert not result.citation_validation.invalid_evidence_ids
    assert not result.citation_validation.invalid_citation_ids


def test_alert_only_mode_has_no_tool_evidence(
    investigation_agent: InvestigationAgent,
) -> None:
    result = investigation_agent.run_alert_only(
        "ALT-PY-001", provider="offline"
    )
    assert result.output.evidence_ids == []
    assert result.output.citation_ids == []
    assert result.tool_calls == []


def test_live_mode_requires_explicit_configuration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("TRACEPILOT_MODEL", raising=False)
    monkeypatch.delenv("TRACEPILOT_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    with pytest.raises(LiveModelConfigurationError, match="TRACEPILOT_MODEL"):
        build_chat_model("live")


def test_no_rag_runs_two_tools(
    investigation_agent: InvestigationAgent,
) -> None:
    result = investigation_agent.run(
        "ALT-PY-004", provider="offline", use_rag=False
    )
    assert len(result.tool_calls) == 2
    assert result.output.citation_ids == []
    assert result.output.verdict == "benign"
    assert "未启用知识库检索" in result.output.telemetry_gaps


def test_result_is_json_serializable(
    investigation_agent: InvestigationAgent,
) -> None:
    result = investigation_agent.run("ALT-PY-003", provider="offline")
    encoded = json.dumps(result.model_dump(mode="json"), ensure_ascii=False)
    assert "ALT-PY-003" in encoded
    assert result.output.verdict == "malicious"
