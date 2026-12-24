from __future__ import annotations

import json

from langchain_core.messages import AIMessage, ToolMessage

from tracepilot_agent.agent import InvestigationAgent
from tracepilot_agent.rag import (
    SecurityKnowledgeBase,
    expand_query_tokens,
    tokenize,
)
from tracepilot_agent.repository import CaseRepository
from tracepilot_agent.retrieval_evaluation import (
    load_retrieval_eval,
    run_retrieval_benchmark,
)
from tracepilot_agent.tool_context import collect_tool_context
from tracepilot_agent.tools import build_tools


def test_zero_score_placeholders_are_excluded_and_mapping_finds_english_policy() -> None:
    kb = SecurityKnowledgeBase()
    kb.load()
    assert kb.search("zzqv91unmatched") == []
    assert all(hit.score > 0 for hit in kb.search("legacy auth success after password spraying"))
    hits = kb.search("password spraying many failed logins followed by legacy auth success", top_k=3)
    assert hits and hits[0].chunk_id == "KB-IDENTITY-PLAYBOOK-02"
    expanded = expand_query_tokens("password spraying legacy auth")
    assert "密码" in expanded and "喷洒" in expanded and "旧版" in expanded
    assert expanded[: len(tokenize("password spraying legacy auth"))] == tokenize("password spraying legacy auth")


def test_retrieval_eval_set_has_prelisted_answers_and_three_comparisons() -> None:
    dataset = load_retrieval_eval()
    queries = dataset["queries"]
    assert sum(1 for q in queries if q["category"] == "answerable" and q["language"] == "zh") == 8
    assert sum(1 for q in queries if q["category"] == "answerable" and q["language"] in {"en", "mixed"}) == 8
    assert sum(1 for q in queries if q["category"] == "out_of_domain") == 8
    assert all(q["acceptable_chunk_ids"] for q in queries if q["category"] == "answerable")
    assert all(not q["acceptable_chunk_ids"] for q in queries if q["category"] == "out_of_domain")

    report = run_retrieval_benchmark()
    assert set(report["modes"]) == {"raw_bm25", "zero_filtered", "glossary_expanded"}
    raw = report["modes"]["raw_bm25"]
    zero = report["modes"]["zero_filtered"]
    mapped = report["modes"]["glossary_expanded"]
    assert raw["metrics"]["hit_at_3"] == 0.875
    assert raw["metrics"]["mrr"] == 0.7812
    assert raw["metrics"]["out_of_domain_false_recall_rate"] == 1.0
    assert zero["metrics"]["hit_at_3"] == 0.875
    assert zero["metrics"]["out_of_domain_false_recall_rate"] == 0.0
    assert {item["id"] for item in zero["failures"]["answerable_misses"]} == {"EN-02", "EN-04"}
    assert mapped["metrics"]["hit_at_3"] == 1.0
    assert mapped["metrics"]["mrr"] == 0.9688
    assert mapped["metrics"]["out_of_domain_false_recall_rate"] == 0.0
    assert mapped["failures"] == {"answerable_misses": [], "out_of_domain_false_recalls": []}
    assert all(hit["score"] > 0 for hit in zero["query_results"][0]["returned"])


def _tm(name: str, call_id: str, payload: dict | str, status: str = "success") -> ToolMessage:
    content = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False)
    return ToolMessage(content=content, tool_call_id=call_id, name=name, status=status)


def test_tool_context_rejects_cross_alert_timeout_parse_and_orphan_results() -> None:
    calls = [
        {"name": "search_telemetry", "args": {"alert_id": "ALT-PY-001"}, "id": "good-t"},
        {"name": "search_telemetry", "args": {"alert_id": "ALT-PY-002"}, "id": "cross"},
        {"name": "get_entity_context", "args": {"alert_id": "ALT-PY-001"}, "id": "ctx-timeout"},
        {"name": "get_entity_context", "args": {"alert_id": "ALT-PY-001"}, "id": "ctx-parse"},
        {"name": "search_security_knowledge", "args": {"query": "policy"}, "id": "rag-ok"},
        {"name": "search_security_knowledge", "args": {"query": "policy"}, "id": "rag-timeout"},
        {"name": "search_telemetry", "args": {"alert_id": "ALT-PY-001"}, "id": "missing"},
    ]
    messages = [
        AIMessage(content="", tool_calls=calls),
        _tm("search_telemetry", "good-t", {
            "events": [{"id": "EV-OK", "message": "ok", "details": {}}],
            "event_signals": ["approved_automation"],
            "evidence_ids": ["EV-OK"],
        }),
        _tm("search_telemetry", "cross", {
            "events": [{"id": "EV-CROSS", "message": "other alert", "details": {}}],
            "event_signals": ["approved_automation"],
            "evidence_ids": ["EV-CROSS"],
        }),
        _tm("get_entity_context", "ctx-timeout", "timeout", status="error"),
        _tm("get_entity_context", "ctx-parse", "not-json"),
        _tm("search_security_knowledge", "rag-ok", {
            "query": "policy",
            "results": [{"chunk_id": "KB-OK", "title": "ok", "heading": "h", "content": "c", "score": 1.0}],
            "citation_ids": ["KB-OK"],
        }),
        _tm("search_security_knowledge", "rag-timeout", {"error": "upstream timeout"}),
        _tm("search_security_knowledge", "orphan", {
            "results": [{"chunk_id": "KB-ORPHAN"}], "citation_ids": ["KB-ORPHAN"],
        }),
    ]
    context = collect_tool_context(messages, "ALT-PY-001")
    assert context.evidence_ids == ["EV-OK"]
    assert context.citation_ids == ["KB-OK"]
    assert [hit["chunk_id"] for hit in context.retrieval_hits] == ["KB-OK"]
    assert [event["id"] for event in context.events] == ["EV-OK"]
    assert context.successful_tools == ["search_telemetry", "search_security_knowledge"]
    reasons = {failure["tool_call_id"]: failure["reason"] for failure in context.failures}
    assert reasons["cross"] == "alert_id_mismatch"
    assert reasons["ctx-timeout"].startswith("tool_error_status")
    assert reasons["ctx-parse"] == "tool_result_parse_error"
    assert reasons["rag-timeout"].startswith("tool_error_payload")
    assert reasons["orphan"] == "orphan_tool_result"
    assert reasons["missing"] == "missing_tool_result"
    assert all(item["accepted"] is False for item in context.summaries if item.get("rejection"))


def _base_conversation(hit_results: list[dict], telemetry_gaps: list[str] | None = None, citation_ids: list[str] | None = None) -> list:
    case = CaseRepository().get("ALT-PY-001")
    event = case.events[0]
    calls = [
        {"name": "search_telemetry", "args": {"alert_id": "ALT-PY-001"}, "id": "c1"},
        {"name": "get_entity_context", "args": {"alert_id": "ALT-PY-001"}, "id": "c2"},
        {"name": "search_security_knowledge", "args": {"query": "powershell 分诊 规则"}, "id": "c3"},
    ]
    output = {
        "verdict": "malicious",
        "confidence": 0.9,
        "risk_score": 80,
        "summary": "测试输出",
        "evidence_ids": [event.id],
        "citation_ids": citation_ids if citation_ids is not None else [],
        "recommended_actions": [],
        "telemetry_gaps": telemetry_gaps or [],
    }
    return [
        AIMessage(content="", tool_calls=calls),
        _tm("search_telemetry", "c1", {
            "alert": case.alert.model_dump(mode="json"),
            "events": [event.model_dump(mode="json")],
            "event_signals": event.details.get("signals", []),
            "evidence_ids": [event.id],
        }),
        _tm("get_entity_context", "c2", {
            "asset": None, "user_context": None, "intel": [], "related_alerts": [],
            "context_signals": [], "evidence_ids": [event.id],
        }),
        _tm("search_security_knowledge", "c3", {
            "query": "powershell 分诊 规则",
            "results": hit_results,
            "citation_ids": [hit["chunk_id"] for hit in hit_results],
            "matched": bool(hit_results),
        }),
        AIMessage(content=json.dumps(output, ensure_ascii=False)),
    ]


def _run_with_repair(monkeypatch, first_messages: list, repair_factory):
    invocations = []

    def fake(self, agent, messages, budget, max_calls):
        invocations.append(list(messages))
        if len(invocations) == 1:
            return first_messages
        return repair_factory(messages)

    monkeypatch.setattr(InvestigationAgent, "_invoke_with_budget", fake)
    result = InvestigationAgent().run("ALT-PY-001", provider="offline")
    return result, invocations


def test_retrieval_hit_omitted_from_citations_gets_one_repair_then_needs_review(monkeypatch) -> None:
    hit = {"chunk_id": "KB-TRIAGE-POLICY-02", "title": "分诊", "heading": "恶意判定", "content": "c", "score": 1.0}
    first = _base_conversation([hit], citation_ids=[])

    def insist(messages):
        output = {
            "verdict": "malicious", "confidence": 0.9, "risk_score": 80, "summary": "坚持漏引",
            "evidence_ids": ["EV-PY-001-01"], "citation_ids": [], "recommended_actions": [], "telemetry_gaps": [],
        }
        return [*messages, AIMessage(content=json.dumps(output, ensure_ascii=False))]

    result, invocations = _run_with_repair(monkeypatch, first, insist)
    assert len(invocations) == 2
    assert result.status == "needs_review"
    assert result.checks is not None and result.checks.repair_attempted is True
    assert "retrieval_hits_not_cited" in result.checks.issues
    assert result.available_citation_ids == ["KB-TRIAGE-POLICY-02"]
    assert result.output is not None and result.output.citation_ids == []


def test_repair_can_add_hit_citation_and_make_contract_ok(monkeypatch) -> None:
    hit = {"chunk_id": "KB-TRIAGE-POLICY-02", "title": "分诊", "heading": "恶意判定", "content": "c", "score": 1.0}
    first = _base_conversation([hit], citation_ids=[])

    def repair(messages):
        output = {
            "verdict": "malicious", "confidence": 0.9, "risk_score": 80, "summary": "已补引用",
            "evidence_ids": ["EV-PY-001-01"], "citation_ids": ["KB-TRIAGE-POLICY-02"],
            "recommended_actions": [], "telemetry_gaps": [],
        }
        return [*messages, AIMessage(content=json.dumps(output, ensure_ascii=False))]

    result, invocations = _run_with_repair(monkeypatch, first, repair)
    assert len(invocations) == 2
    assert result.checks is not None and result.checks.repair_attempted is True
    assert result.checks.issues == [] and result.status == "ok"
    assert result.output is not None and result.output.citation_ids == ["KB-TRIAGE-POLICY-02"]


def test_no_retrieval_hit_requires_explicit_gap_and_forbids_forced_citation(monkeypatch) -> None:
    disclosed = _base_conversation([], telemetry_gaps=["知识库无匹配：未检索到相关规则"], citation_ids=[])

    def keep_disclosed(messages):
        return [*messages, AIMessage(content=disclosed[-1].content)]

    result, invocations = _run_with_repair(monkeypatch, disclosed, keep_disclosed)
    assert len(invocations) == 1  # already valid; no repair needed
    assert result.status == "ok" and result.checks is not None
    assert result.checks.knowledge_gap is True and result.checks.issues == []
    assert result.output is not None and result.output.citation_ids == []

    undisclosed = _base_conversation([], telemetry_gaps=[], citation_ids=[])
    def insist_undisclosed(messages):
        return [*messages, AIMessage(content=undisclosed[-1].content)]

    result2, invocations2 = _run_with_repair(monkeypatch, undisclosed, insist_undisclosed)
    assert len(invocations2) == 2
    assert result2.status == "needs_review" and result2.checks is not None
    assert "knowledge_gap_not_disclosed" in result2.checks.issues
    assert result2.checks.knowledge_gap is True

    forced = _base_conversation([], telemetry_gaps=["知识库无匹配"], citation_ids=["KB-FAKE"])
    def insist_forced(messages):
        return [*messages, AIMessage(content=forced[-1].content)]

    result3, invocations3 = _run_with_repair(monkeypatch, forced, insist_forced)
    assert len(invocations3) == 2
    assert result3.status == "needs_review" and result3.checks is not None
    assert "cited_without_knowledge_hit" in result3.checks.issues
    assert "invalid_citation_ids" in result3.checks.issues


def test_offline_agent_discloses_knowledge_gap_when_index_has_no_match(monkeypatch) -> None:
    agent = InvestigationAgent()
    monkeypatch.setattr(agent.knowledge_base, "search", lambda *args, **kwargs: [])
    result = agent.run("ALT-PY-001", provider="offline")
    assert result.output is not None
    assert result.output.citation_ids == []
    assert any("知识" in gap or "无匹配" in gap for gap in result.output.telemetry_gaps)
    assert result.checks is not None
    assert result.checks.knowledge_gap is True
    assert result.checks.issues == []
    assert result.status == "ok"


def test_rag_disabled_does_not_require_knowledge_citation() -> None:
    result = InvestigationAgent().run("ALT-PY-004", provider="offline", use_rag=False)
    assert result.output is not None and result.output.citation_ids == []
    assert result.checks is not None and result.checks.knowledge_gap is False
    assert "no_knowledge" not in " ".join(result.checks.issues)
    assert result.status == "ok"


def test_runtime_tools_block_other_alert_before_lookup(monkeypatch):
    agent = InvestigationAgent()
    requested = []
    original = agent.repository.get

    def track(alert_id):
        requested.append(alert_id)
        return original(alert_id)

    def invoke(self, graph, messages, budget, max_calls):
        # Exercise tools from the actual graph built for this investigation.
        tools = graph.get_graph().nodes["tools"].data.tools_by_name
        for name in ("search_telemetry", "get_entity_context"):
            denied = json.loads(tools[name].invoke({"alert_id": "ALT-PY-002"}))
            assert denied == {"ok": False, "error": "alert_id_mismatch"}
        return [AIMessage(content="{}")]

    monkeypatch.setattr(agent.repository, "get", track)
    monkeypatch.setattr(InvestigationAgent, "_invoke_with_budget", invoke)
    agent.run("ALT-PY-001", provider="offline")
    assert requested == ["ALT-PY-001"]


def test_wrong_response_is_not_citable_and_rejected_data_is_not_saved():
    tools = build_tools(CaseRepository(), SecurityKnowledgeBase(), include_rag=False)
    for tool in tools:
        foreign = json.loads(tool.invoke({"alert_id": "ALT-PY-002"}))
        for requested in ("ALT-PY-001", "ALT-PY-002"):
            call = {"name": tool.name, "id": "test", "args": {"alert_id": requested}}
            messages = [
                AIMessage(content="", tool_calls=[call]),
                _tm(tool.name, "test", foreign),
            ]
            context = collect_tool_context(messages, "ALT-PY-001")
            assert not context.evidence_ids and not context.events and not context.signals
            assert not context.successful_tools
            assert context.failures[0]["reason"] == "alert_id_mismatch"
            assert context.summaries[0]["result"] == {}


def test_context_does_not_authorize_event_ids_after_telemetry_failure():
    alert_id = "ALT-PY-001"
    tools = build_tools(CaseRepository(), SecurityKnowledgeBase(), include_rag=False)
    calls = [
        {"name": t.name, "id": t.name, "args": {"alert_id": alert_id}}
        for t in tools
    ]
    payload = json.loads(tools[1].invoke({"alert_id": alert_id}))
    messages = [
        AIMessage(content="", tool_calls=calls),
        _tm(tools[0].name, tools[0].name, "timeout", status="error"),
        _tm(tools[1].name, tools[1].name, payload),
    ]
    context = collect_tool_context(messages, alert_id)
    assert context.evidence_ids
    assert not any(i.startswith("EV-") for i in context.evidence_ids)
