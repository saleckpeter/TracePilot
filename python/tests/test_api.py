from __future__ import annotations

from fastapi.testclient import TestClient

from tracepilot_agent.service import app


client = TestClient(app)


def test_health_reports_offline_assets() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["case_count"] == 12
    assert payload["knowledge_chunks"] >= 5


def test_triage_endpoint_runs_offline_agent() -> None:
    response = client.post(
        "/v1/triage",
        json={"alert_id": "ALT-PY-001", "provider": "offline"},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["output"]["verdict"] == "malicious"
    assert len(payload["tool_calls"]) == 3
    assert payload["citation_validation"]["invalid_citation_ids"] == []


def test_knowledge_search_endpoint() -> None:
    response = client.get(
        "/v1/knowledge/search",
        params={"query": "终端 PowerShell 下载链", "top_k": 3},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["results"]
    assert payload["results"][0]["chunk_id"].startswith("KB-")


def test_unknown_alert_returns_404() -> None:
    response = client.post(
        "/v1/triage",
        json={"alert_id": "ALT-NOT-FOUND", "provider": "offline"},
    )
    assert response.status_code == 404


def test_imported_case_can_be_investigated() -> None:
    case = {
        "alert": {
            "id": "ALT-PY-IMPORTED",
            "title": "导入的签名运维任务",
            "description": "签名运维工具连接可信内部目标。",
            "severity": "medium",
            "source": "EDR",
            "kind": "endpoint",
            "rule": "Imported administrative activity",
            "business_context": "变更窗口内的批准任务。",
            "tags": ["import"],
            "entity": {
                "user": "ops.import",
                "host": "OPS-IMPORT-01",
                "ip": "10.0.0.20",
            },
        },
        "events": [
            {
                "id": "EV-IMPORT-001",
                "timestamp": "2026-11-07T12:00:00Z",
                "source": "EDR",
                "message": "签名工具执行批准任务",
                "details": {
                    "signals": [
                        "approved_automation",
                        "signed_process",
                        "trusted_destination",
                    ]
                },
                "raw": "signed=true approved=true target=intranet",
            }
        ],
        "asset": {
            "hostname": "OPS-IMPORT-01",
            "owner": "Ops",
            "criticality": "medium",
            "sensitive_data": [],
            "signals": [],
        },
        "user_context": {
            "display_name": "导入测试账号",
            "department": "Ops",
            "privileged": True,
            "mfa_enabled": False,
        },
        "intel": [],
        "related_alerts": [],
    }
    imported = client.post("/v1/cases/import", json=case)
    assert imported.status_code == 200
    assert imported.json()["alert_id"] == "ALT-PY-IMPORTED"

    triage = client.post(
        "/v1/triage",
        json={"alert_id": "ALT-PY-IMPORTED", "provider": "offline"},
    )
    assert triage.status_code == 200
    assert triage.json()["output"]["verdict"] == "benign"


def test_triage_run_is_persisted_with_history() -> None:
    response = client.post(
        "/v1/triage",
        json={"alert_id": "ALT-PY-005", "provider": "offline"},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["run_id"].startswith("RUN-")
    assert payload["checks"]["issues"] == []

    history = client.get("/v1/alerts/ALT-PY-005/runs")
    assert history.status_code == 200
    assert any(run["run_id"] == payload["run_id"] for run in history.json()["runs"])


def test_review_is_written_and_read_back() -> None:
    run = client.post(
        "/v1/triage",
        json={"alert_id": "ALT-PY-006", "provider": "offline"},
    ).json()

    reviewed = client.post(
        f"/v1/runs/{run['run_id']}/disposition",
        json={"decision": "escalate", "note": "需要升级", "reviewer": "analyst-01"},
    )
    assert reviewed.status_code == 200
    assert reviewed.json()["review"]["decision"] == "escalate"

    fetched = client.get(f"/v1/runs/{run['run_id']}")
    assert fetched.status_code == 200
    assert fetched.json()["review"]["note"] == "需要升级"


def test_review_unknown_run_returns_404() -> None:
    response = client.post(
        "/v1/runs/RUN-does-not-exist/disposition",
        json={"decision": "confirm_agent", "reviewer": "analyst-01"},
    )
    assert response.status_code == 404


def test_alert_listing_matches_repository() -> None:
    response = client.get("/v1/alerts")
    assert response.status_code == 200
    alerts = response.json()["alerts"]
    assert len(alerts) >= 12
    assert any(item["alert_id"] == "ALT-PY-001" for item in alerts)
