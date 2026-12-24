from __future__ import annotations

import json

import pytest
from langchain_core.messages import AIMessage, ToolMessage

from tracepilot_agent import models
from tracepilot_agent.agent import InvestigationAgent
from tracepilot_agent.contrastive import CONTRASTIVE_CASES_PATH, load_contrastive_labels
from tracepilot_agent.evaluation import deterministic_baseline
from tracepilot_agent.models import OfflineTriageChatModel
from tracepilot_agent.repository import CaseRepository


def _probe(repo, original_id: str, field: str, flip: bool):
    case = repo.get(original_id).model_copy(deep=True)
    case.ground_truth = None
    case.alert.id = f"PROBE-{original_id}-{field}-{int(flip)}"
    if field == "device_id":
        case.events[1].message = "通过公司上海 VPN 出口重新连接"
        for event in case.events:
            event.details["resource_access"] = "normal"
        if flip:
            old = case.events[1].details[field]
            case.events[1].details[field] = "DEV-OTHER-9F2C"
            case.events[1].raw = case.events[1].raw.replace(old, "DEV-OTHER-9F2C")
    elif field == "sensitive_content":
        case.alert.title = "单次上传量超过基线"
        case.alert.description = "监测到大流量上传。"
        case.alert.business_context = ""
        case.events[0].message = "签名备份代理上传 1.8 GB 文件"
        case.events[0].details[field] = flip
    repo.add(case)
    return case


@pytest.mark.parametrize(
    ("original_id", "field"),
    [("ALT-PY-002", "device_id"), ("ALT-PY-004", "sensitive_content")],
)
def test_structured_fact_flip_blocks_benign_in_rule_and_offline_model(
    original_id: str, field: str
) -> None:
    agent = InvestigationAgent()
    normal = _probe(agent.repository, original_id, field, False)
    flipped = _probe(agent.repository, original_id, field, True)

    normal_baseline = deterministic_baseline(normal)
    flipped_baseline = deterministic_baseline(flipped)
    normal_offline = agent.run(normal.alert.id, provider="offline")
    flipped_offline = agent.run(flipped.alert.id, provider="offline")

    assert normal_baseline.output is not None and normal_baseline.output.verdict == "benign"
    assert normal_offline.output is not None and normal_offline.output.verdict == "benign"
    assert flipped_baseline.output is not None and flipped_baseline.output.verdict != "benign"
    assert flipped_offline.output is not None and flipped_offline.output.verdict != "benign"
    assert flipped_offline.status == "ok"  # offline model itself repairs the verdict
    assert flipped_offline.checks is not None
    assert flipped_offline.checks.fact_status == "conflicted"
    assert flipped_offline.checks.fact_conflicts
    reason_text = " ".join(flipped_offline.checks.fact_conflicts)
    assert ("设备" in reason_text) if field == "device_id" else ("敏感" in reason_text)
    changed_event = flipped.events[1 if field == "device_id" else 0]
    assert changed_event.id in flipped_offline.checks.conflict_evidence_ids
    assert changed_event.id in flipped_offline.available_evidence_ids
    assert changed_event.id not in [
        item for item in flipped_offline.citation_validation.invalid_evidence_ids
    ]


def test_missing_structured_field_is_not_treated_as_explicit_denial() -> None:
    agent = InvestigationAgent()
    device = _probe(agent.repository, "ALT-PY-002", "device_id", False)
    del device.events[1].details["device_id"]
    dlp = _probe(agent.repository, "ALT-PY-004", "sensitive_content", False)
    del dlp.events[0].details["sensitive_content"]

    for case in (device, dlp):
        baseline = deterministic_baseline(case)
        offline = agent.run(case.alert.id, provider="offline")
        assert baseline.output is not None and baseline.output.verdict != "benign"
        assert offline.output is not None and offline.output.verdict != "benign"
        assert offline.checks is not None
        assert offline.checks.fact_status == "incomplete"
        assert offline.checks.fact_conflicts == []
        assert offline.checks.fact_gaps
        gap_text = " ".join(offline.checks.fact_gaps)
        assert "不一致" not in gap_text


def test_irrelevant_structured_and_raw_change_keeps_normal_control_benign() -> None:
    agent = InvestigationAgent()
    case = _probe(agent.repository, "ALT-PY-004", "sensitive_content", False)
    before = deterministic_baseline(case).output.verdict
    case.events[0].details["collector_region"] = "eu-west-1"
    case.events[0].raw += " collector=eu-west-1"
    case.events[0].details["correlation_note"] = "routine rotation"
    after = deterministic_baseline(case).output.verdict
    offline = agent.run(case.alert.id, provider="offline")

    assert before == after == "benign"
    assert offline.output is not None and offline.output.verdict == "benign"
    assert offline.status == "ok"


def _tool_message(name: str, call_id: str, payload: dict) -> ToolMessage:
    return ToolMessage(
        content=json.dumps(payload, ensure_ascii=False),
        tool_call_id=call_id,
        name=name,
    )


def _conflict_conversation(event_id: str = "EV-CONFLICT-01") -> list:
    alert = {
        "id": "ALT-PY-004",
        "title": "单次上传量超过基线",
        "description": "监测到大流量上传。",
        "severity": "medium",
        "source": "DLP",
        "kind": "data",
        "rule": "Unusual Outbound Data Volume",
        "business_context": "",
        "tags": [],
        "entity": {"user": "u", "host": "h", "ip": "10.0.0.1"},
    }
    calls = [
        {"name": "search_telemetry", "args": {"alert_id": "ALT-PY-004"}, "id": "c1"},
        {"name": "get_entity_context", "args": {"alert_id": "ALT-PY-004"}, "id": "c2"},
        {"name": "search_security_knowledge", "args": {"query": "数据外传 敏感内容"}, "id": "c3"},
    ]
    event = {
        "id": event_id,
        "timestamp": "2026-11-07T03:08:41Z",
        "source": "DLP",
        "message": "签名备份代理上传 1.8 GB 文件",
        "details": {
            "signals": ["approved_automation", "signed_process", "trusted_destination"],
            "sensitive_content": True,
        },
        "raw": "process=backup-agent.exe signed=true sensitive=true",
    }
    payloads = {
        "c1": {
            "alert": alert,
            "events": [event],
            "event_signals": event["details"]["signals"],
            "evidence_ids": [event_id],
        },
        "c2": {
            "asset": None,
            "user_context": None,
            "intel": [],
            "related_alerts": [],
            "context_signals": [],
            "evidence_ids": [event_id],
        },
        "c3": {
            "query": "数据外传 敏感内容",
            "results": [
                {
                    "chunk_id": "KB-DATA-TRANSFER-PLAYBOOK-02",
                    "title": "数据外传告警调查手册",
                    "heading": "正常备份与测试产物",
                    "content": "DLP 发现敏感数据应升级。",
                    "score": 1.0,
                }
            ],
            "citation_ids": ["KB-DATA-TRANSFER-PLAYBOOK-02"],
        },
    }
    benign = {
        "verdict": "benign",
        "confidence": 0.99,
        "risk_score": 5,
        "summary": "模型坚持认为是正常备份。",
        "evidence_ids": [event_id],
        "citation_ids": ["KB-DATA-TRANSFER-PLAYBOOK-02"],
        "recommended_actions": ["关闭"],
        "telemetry_gaps": [],
    }
    return [
        AIMessage(content="", tool_calls=calls),
        _tool_message("search_telemetry", "c1", payloads["c1"]),
        _tool_message("get_entity_context", "c2", payloads["c2"]),
        _tool_message("search_security_knowledge", "c3", payloads["c3"]),
        AIMessage(content=json.dumps(benign, ensure_ascii=False)),
    ]


def test_contract_blocks_insisting_benign_after_exactly_one_repair(monkeypatch) -> None:
    initial = _conflict_conversation()
    invocations = []

    def fake_invoke(self, agent, messages, budget, max_calls):
        invocations.append(list(messages))
        if len(invocations) == 1:
            return initial
        last = initial[-1]
        assert isinstance(last, AIMessage)
        return [*messages, AIMessage(content=last.content)]

    monkeypatch.setattr(InvestigationAgent, "_invoke_with_budget", fake_invoke)
    result = InvestigationAgent().run("ALT-PY-004", provider="offline")

    assert len(invocations) == 2
    assert result.status == "needs_review"
    assert result.output is not None and result.output.verdict == "benign"
    assert result.output.summary == "模型坚持认为是正常备份。"
    assert result.checks is not None
    assert result.checks.repair_attempted is True
    assert "benign_contradicted_by_facts" in result.checks.issues
    assert any("敏感" in reason for reason in result.checks.fact_conflicts)
    assert "EV-CONFLICT-01" in result.checks.conflict_evidence_ids


def test_alert_only_with_fabricated_ids_is_needs_review(monkeypatch) -> None:
    fake_output = {
        "verdict": "benign",
        "confidence": 0.7,
        "risk_score": 20,
        "summary": "仅凭告警。",
        "evidence_ids": ["EV-FAKE-ALERT-ONLY"],
        "citation_ids": ["KB-FAKE-ALERT-ONLY"],
        "recommended_actions": [],
        "telemetry_gaps": [],
    }
    monkeypatch.setattr(
        OfflineTriageChatModel,
        "invoke",
        lambda self, _messages: AIMessage(content=json.dumps(fake_output, ensure_ascii=False)),
    )
    result = InvestigationAgent().run_alert_only("ALT-PY-001", provider="offline")

    assert result.status == "needs_review"
    assert result.output is not None
    assert result.checks is not None
    assert result.checks.evidence_ids_valid is False
    assert result.checks.citations_valid is False
    assert "invalid_evidence_ids" in result.checks.issues
    assert "invalid_citation_ids" in result.checks.issues
    assert "alert_only_ids_must_be_empty" in result.checks.issues
    assert result.citation_validation.invalid_evidence_ids == ["EV-FAKE-ALERT-ONLY"]
    assert result.citation_validation.invalid_citation_ids == ["KB-FAKE-ALERT-ONLY"]


def test_alert_only_empty_arrays_are_normal() -> None:
    result = InvestigationAgent().run_alert_only("ALT-PY-001", provider="offline")
    assert result.status == "ok"
    assert result.output is not None
    assert result.output.evidence_ids == [] and result.output.citation_ids == []
    assert result.checks is not None and result.checks.issues == []
    assert result.checks.evidence_ids_valid is True and result.checks.citations_valid is True


@pytest.mark.parametrize(
    "field", ["device_id", "sensitive_content", "approved_for_current_task", "destination_reputation"]
)
def test_unlabelled_facts_block_benign_even_without_legacy_signals(monkeypatch, field):
    repo = CaseRepository(CONTRASTIVE_CASES_PATH, require_labels=False)
    agent = InvestigationAgent(repository=repo)
    # Preserve real tool calls and IDs. Only the decision is replaced.
    original = models._agent_output
    decisions = []

    def insist_benign(*args):
        decisions.append("benign")
        return dict(original(*args), verdict="benign")

    monkeypatch.setattr(models, "_agent_output", insist_benign)
    pair = next(
        p for p in load_contrastive_labels()["pairs"]
        if field in p["allowed_changes"]["detail_fields"]
        and p["expected_verdicts"]["base"] == "benign"
    )
    for side, conflict in (("base", False), ("changed", True)):
        case = repo.get(pair["alert_ids"][side])
        assert not any(event.details.get("signals") for event in case.events)
        decisions.clear()
        run = agent.run(case.alert.id, provider="offline")
        assert run.output.verdict == "benign"
        assert run.status == ("needs_review" if conflict else "ok")
        assert run.checks.repair_attempted is conflict
        assert len(decisions) == (2 if conflict else 1)
        if conflict:
            assert run.checks.issues == ["benign_contradicted_by_facts"]
            changed = case.events[pair["allowed_changes"]["event_index"]]
            assert changed.id in run.checks.conflict_evidence_ids


def test_malicious_intelligence_blocks_auto_clear_without_assuming_execution(monkeypatch):
    repo = CaseRepository(CONTRASTIVE_CASES_PATH, require_labels=False)
    agent = InvestigationAgent(repository=repo)
    original = models._agent_output
    monkeypatch.setattr(models, "_agent_output", lambda *args: dict(original(*args), verdict="benign"))
    case = next(c for c in repo.list() if c.alert.kind == "endpoint" and
                any(i.reputation == "malicious" for i in c.intel))
    run = agent.run(case.alert.id, provider="offline")
    assert run.status == "needs_review" and run.checks.repair_attempted
    assert run.output.verdict == "benign"
    assert any(e.startswith("TI-") for e in run.checks.conflict_evidence_ids)


def test_authorized_network_inventory_is_distinct_from_content_transfer():
    agent = InvestigationAgent()
    case = agent.repository.get("ALT-PY-012").model_copy(deep=True)
    case.alert.id = "DEMO-NETWORK-INVENTORY"
    case.alert.rule = "Scheduled Network Inventory"
    agent.repository.add(case)
    assert deterministic_baseline(case).output.verdict == "benign"
    assert agent.run(case.alert.id, provider="offline").output.verdict == "benign"
    case.events[0].details["bytes_sent"] = 45000000
    assert deterministic_baseline(case).output.verdict == "suspicious"
    assert agent.run(case.alert.id, provider="offline").checks.fact_status == "incomplete"
    case.events[0].details["sensitive_content"] = True
    assert agent.run(case.alert.id, provider="offline").checks.fact_status == "conflicted"
