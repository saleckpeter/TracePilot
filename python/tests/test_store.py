from __future__ import annotations

import pytest

from tracepilot_agent.schemas import (
    AgentRunResult,
    CitationValidation,
    ReviewRecord,
    TriageOutput,
)
from tracepilot_agent.store import TracePilotStore


def _case(alert_id: str = "ALT-PY-STORE-001"):
    from tracepilot_agent.schemas import CaseRecord

    return CaseRecord.model_validate(
        {
            "alert": {
                "id": alert_id,
                "title": "持久化测试告警",
                "description": "用于验证 SQLite 存储。",
                "severity": "medium",
                "source": "EDR",
                "kind": "endpoint",
                "rule": "Persistence test",
                "business_context": "测试",
                "tags": [],
                "entity": {"user": "u", "host": "h", "ip": "10.0.0.1"},
            },
            "events": [],
        }
    )


def _result(alert_id: str) -> AgentRunResult:
    return AgentRunResult(
        alert_id=alert_id,
        provider="offline",
        model="offline-policy",
        use_rag=True,
        status="ok",
        output=TriageOutput(
            verdict="benign",
            confidence=0.8,
            risk_score=10,
            summary="测试结论",
            evidence_ids=["EV-1"],
            citation_ids=["KB-1"],
        ),
        citation_validation=CitationValidation(
            valid_evidence_ids=["EV-1"], valid_citation_ids=["KB-1"]
        ),
    )


def test_cases_survive_reopen(tmp_path) -> None:
    path = tmp_path / "tracepilot.db"
    store = TracePilotStore(path)
    store.save_case(_case())
    assert store.case_count() == 1

    reopened = TracePilotStore(path)
    case = reopened.get_case("ALT-PY-STORE-001")
    assert case is not None
    assert case.alert.title == "持久化测试告警"


def test_runs_and_reviews_persist_with_history(tmp_path) -> None:
    path = tmp_path / "tracepilot.db"
    store = TracePilotStore(path)

    first = store.save_run(_result("ALT-PY-STORE-001"))
    second = store.save_run(_result("ALT-PY-STORE-001"))
    assert first.run_id and second.run_id
    assert first.run_id != second.run_id

    reopened = TracePilotStore(path)
    history = reopened.list_runs("ALT-PY-STORE-001")
    assert len(history) == 2
    assert history[0].created_at >= history[1].created_at
    assert reopened.run_count("ALT-PY-STORE-001") == 2

    review = ReviewRecord(
        decision="confirm_agent",
        note="同意结论",
        reviewer="analyst",
        reviewed_at="2026-11-07T23:00:00+00:00",
    )
    reopened.save_review(first.run_id, review)

    payload = TracePilotStore(path).get_run(first.run_id)
    assert payload is not None
    assert payload["review"]["decision"] == "confirm_agent"
    assert payload["review"]["note"] == "同意结论"
    assert TracePilotStore(path).list_runs("ALT-PY-STORE-001")[1].reviewed is True


def test_review_unknown_run_raises(tmp_path) -> None:
    store = TracePilotStore(tmp_path / "tracepilot.db")
    with pytest.raises(KeyError):
        store.save_review(
            "RUN-missing",
            ReviewRecord(
                decision="escalate",
                reviewer="analyst",
                reviewed_at="2026-11-07T23:00:00+00:00",
            ),
        )
