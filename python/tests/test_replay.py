from __future__ import annotations

import json
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from tracepilot_agent.agent import InvestigationAgent
from tracepilot_agent.replay import decorate_run_detail
from tracepilot_agent.repository import CaseRepository
from tracepilot_agent.schemas import (
    AgentRunResult,
    CitationValidation,
    ReviewRecord,
    TriageOutput,
)
from tracepilot_agent.service import app
from tracepilot_agent.store import TracePilotStore

ROOT = Path(__file__).resolve().parents[2]


@contextmanager
def _client_for(path: Path):
    store = TracePilotStore(path)
    agent = InvestigationAgent(repository=CaseRepository(store=store))
    with patch("tracepilot_agent.service.get_store", return_value=store), patch(
        "tracepilot_agent.service.get_agent", return_value=agent
    ), TestClient(app) as client:
        yield client, store, agent


def _resolve_snapshots(run: dict) -> dict[str, dict]:
    return {item["evidence_id"]: item for item in run["evidence_snapshots"]}


def test_two_runs_review_attribution_restart_export_and_zero_model_calls(
    tmp_path: Path, monkeypatch
) -> None:
    path = tmp_path / "replay.db"
    with _client_for(path) as (client, store, agent):
        first = client.post(
            "/v1/triage", json={"alert_id": "ALT-PY-001", "provider": "offline"}
        ).json()
        second = client.post(
            "/v1/triage", json={"alert_id": "ALT-PY-001", "provider": "offline"}
        ).json()
        assert first["run_id"] and second["run_id"]
        assert first["run_id"] != second["run_id"]
        assert first["status"] == second["status"] == "ok"

        snapshots = _resolve_snapshots(first)
        assert set(first["output"]["evidence_ids"]).issubset(snapshots)
        event_snapshot = snapshots["EV-PY-001-01"]
        assert event_snapshot["kind"] == "event"
        assert "WINWORD.EXE" in event_snapshot["raw"]
        assert first["missing_evidence_snapshot_ids"] == []
        assert first["snapshot_coverage"] == "complete"
        assert first["retrieval_status"] == "matched"
        hits = first["retrieval_hits"]
        assert hits and all(hit["tool_call_id"] for hit in hits)
        final_citations = set(first["output"]["citation_ids"])
        cited_chunks = {hit["chunk_id"] for hit in hits if hit["cited_in_final"]}
        assert cited_chunks == final_citations
        assert all(hit["cited_in_final"] == (hit["chunk_id"] in final_citations) for hit in hits)
        assert set(first["citation_validation"]["valid_citation_ids"]) == final_citations

        reviewed = client.post(
            f"/v1/runs/{first['run_id']}/disposition",
            json={"decision": "confirm_agent", "note": "确认第一次", "reviewer": "analyst-a"},
        )
        assert reviewed.status_code == 200
        reviewed_payload = reviewed.json()
        assert reviewed_payload["review"]["run_id"] == first["run_id"]
        assert reviewed_payload["review"]["reviewer"] == "analyst-a"
        assert client.get(f"/v1/runs/{second['run_id']}").json()["review"] is None

        # Replay/review reads must not call a model.
        def boom(*args, **kwargs):
            raise AssertionError("replay attempted to call the model")

        monkeypatch.setattr(agent, "run", boom)
        monkeypatch.setattr(agent, "run_alert_only", boom)
        replay = client.get(f"/v1/runs/{first['run_id']}")
        assert replay.status_code == 200
        replay_payload = replay.json()
        assert replay_payload["run_id"] == first["run_id"]
        assert replay_payload["review"]["note"] == "确认第一次"
        assert replay_payload["output"] == first["output"]
        assert replay_payload["evidence_snapshots"] == first["evidence_snapshots"]
        assert replay_payload["retrieval_hits"] == first["retrieval_hits"]

    # Simulated process restart: new store/repository/agent on the same SQLite file.
    with _client_for(path) as (client, _store, _agent):
        replayed_first = client.get(f"/v1/runs/{first['run_id']}").json()
        replayed_second = client.get(f"/v1/runs/{second['run_id']}").json()
        assert replayed_first["review"]["run_id"] == first["run_id"]
        assert replayed_first["review"]["reviewer"] == "analyst-a"
        assert replayed_second["review"] is None
        assert replayed_second["output"] == second["output"]
        assert replayed_first["evidence_snapshots"] == first["evidence_snapshots"]
        assert replayed_first["run_id"] == first["run_id"]
        exported = replayed_first
        json.dumps(exported, ensure_ascii=False)  # serializable export payload
        history = client.get("/v1/alerts/ALT-PY-001/runs").json()["runs"]
        by_id = {item["run_id"]: item for item in history}
        assert by_id[first["run_id"]]["reviewed"] is True
        assert by_id[second["run_id"]]["reviewed"] is False


def test_legacy_run_without_snapshot_explicitly_reports_missing(tmp_path: Path) -> None:
    store = TracePilotStore(tmp_path / "legacy.db")
    legacy = AgentRunResult(
        alert_id="ALT-PY-001",
        provider="offline",
        model="legacy-model",
        use_rag=True,
        status="ok",
        output=TriageOutput(
            verdict="malicious",
            confidence=0.9,
            risk_score=90,
            summary="旧记录",
            evidence_ids=["EV-OLD-NO-SNAPSHOT"],
            citation_ids=[],
        ),
        citation_validation=CitationValidation(valid_evidence_ids=["EV-OLD-NO-SNAPSHOT"]),
        tool_calls=[],
        tool_messages=[],
    )
    stored = store.save_run(legacy)
    with _client_for(tmp_path / "legacy.db") as (client, _store, _agent):
        response = client.get(f"/v1/runs/{stored.run_id}")
        assert response.status_code == 200
        payload = response.json()
        assert payload["output"]["evidence_ids"] == ["EV-OLD-NO-SNAPSHOT"]
        assert payload["evidence_snapshots"] == []
        assert payload["missing_evidence_snapshot_ids"] == ["EV-OLD-NO-SNAPSHOT"]
        assert payload["snapshot_coverage"] == "missing"
        assert payload["retrieval_hits"] == []
        assert payload["retrieval_status"] == "unavailable"


def test_failed_run_cannot_confirm_nonexistent_conclusion(tmp_path: Path) -> None:
    store = TracePilotStore(tmp_path / "failed.db")
    failed = AgentRunResult(
        alert_id="ALT-PY-001",
        provider="offline",
        model="offline-policy",
        use_rag=True,
        status="execution_failed",
        output=None,
        citation_validation=CitationValidation(),
        error="simulated timeout",
    )
    stored = store.save_run(failed)
    review = ReviewRecord(
        decision="confirm_agent",
        note="should fail",
        reviewer="analyst",
        reviewed_at="2026-11-16T00:00:00+00:00",
    )
    with pytest.raises(ValueError, match="Cannot confirm_agent"):
        store.save_review(stored.run_id, review)

    with _client_for(tmp_path / "failed.db") as (client, _store, _agent):
        detail = client.get(f"/v1/runs/{stored.run_id}").json()
        assert detail["output"] is None
        assert detail["snapshot_coverage"] == "no_output"
        assert detail["evidence_snapshots"] == []
        rejected = client.post(
            f"/v1/runs/{stored.run_id}/disposition",
            json={"decision": "confirm_agent", "reviewer": "analyst"},
        )
        assert rejected.status_code == 409
        assert "Cannot confirm_agent" in rejected.json()["detail"]
        escalated = client.post(
            f"/v1/runs/{stored.run_id}/disposition",
            json={"decision": "escalate", "note": "转人工", "reviewer": "analyst"},
        )
        assert escalated.status_code == 200
        assert escalated.json()["review"]["decision"] == "escalate"
        assert escalated.json()["review"]["run_id"] == stored.run_id


def test_historical_report_replay_distinguishes_retrieval_and_missing_snapshot() -> None:
    report_path = ROOT / "evaluations/historical-2026-11-08.json"
    report = json.loads(report_path.read_text(encoding="utf-8"))
    rag_run = report["systems"]["agent_rag"]["runs"][0]
    detail = decorate_run_detail(rag_run)
    assert detail["evidence_snapshots"]
    assert detail["missing_evidence_snapshot_ids"] == []
    assert detail["retrieval_status"] == "matched"
    assert detail["retrieval_hits"]
    alert_only = decorate_run_detail(report["systems"]["alert_only"]["runs"][0])
    assert alert_only["retrieval_status"] == "disabled"
    assert alert_only["retrieval_hits"] == []
    assert alert_only["missing_evidence_snapshot_ids"] == ["EV-ALT-PY-001"]
    assert alert_only["snapshot_coverage"] == "missing"
    # Original nested run is not mutated by replay decoration.
    assert "evidence_snapshots" not in rag_run


def test_pre_existing_sqlite_rows_read_after_replay_additions_without_data_loss(tmp_path: Path) -> None:
    import sqlite3
    from tracepilot_agent.store import SCHEMA

    path = tmp_path / "pre-existing.db"
    connection = sqlite3.connect(path)
    connection.executescript(SCHEMA)
    old_payload = {
        "run_id": "RUN-LEGACY-1",
        "alert_id": "ALT-PY-001",
        "provider": "offline",
        "model": "old-model",
        "use_rag": True,
        "status": "ok",
        "output": {
            "verdict": "malicious", "confidence": 0.9, "risk_score": 80,
            "summary": "旧版记录", "evidence_ids": ["EV-OLD"], "citation_ids": [],
            "recommended_actions": [], "telemetry_gaps": [],
        },
        "tool_calls": [],
        "tool_messages": [],
        "available_evidence_ids": ["EV-OLD"],
        "available_citation_ids": [],
        "citation_validation": {
            "valid_evidence_ids": ["EV-OLD"], "invalid_evidence_ids": [],
            "valid_citation_ids": [], "invalid_citation_ids": [],
        },
        "checks": None,
        "review": None,
        "latency_ms": 1.0,
        "error": None,
    }
    connection.execute(
        "INSERT INTO runs (run_id, alert_id, provider, model, status, verdict, risk_score, use_rag, payload, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ("RUN-LEGACY-1", "ALT-PY-001", "offline", "old-model", "ok", "malicious", 80, 1, json.dumps(old_payload, ensure_ascii=False), "2026-11-01T00:00:00+00:00"),
    )
    connection.execute(
        "INSERT INTO reviews (run_id, decision, note, reviewer, reviewed_at) VALUES (?, ?, ?, ?, ?)",
        ("RUN-LEGACY-1", "escalate", "旧复核", "legacy-analyst", "2026-11-01T01:00:00+00:00"),
    )
    connection.commit()
    connection.close()

    store = TracePilotStore(path)
    payload = store.get_run("RUN-LEGACY-1")
    assert payload is not None
    assert payload["review"]["note"] == "旧复核"
    assert payload["review"]["run_id"] == "RUN-LEGACY-1"
    assert payload["output"]["summary"] == "旧版记录"
    assert store.list_runs("ALT-PY-001")[0].reviewed is True
    detail = decorate_run_detail(payload)
    assert detail["evidence_snapshots"] == []
    assert detail["missing_evidence_snapshot_ids"] == ["EV-OLD"]
    assert detail["snapshot_coverage"] == "missing"
    assert detail["review"]["reviewer"] == "legacy-analyst"
