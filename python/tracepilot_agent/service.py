from __future__ import annotations

import os
from datetime import datetime, timezone
from functools import lru_cache
from typing import Literal

import uvicorn
from fastapi import FastAPI, HTTPException, Query

from .agent import InvestigationAgent
from .env import load_local_env
from .evaluation import run_comparison
from .models import LiveModelConfigurationError
from .replay import decorate_run_detail
from .repository import CaseRepository
from .schemas import (
    CaseRecord,
    EvaluationRequest,
    ReviewRecord,
    ReviewRequest,
    TriageRequest,
)
from .store import TracePilotStore

load_local_env()


@lru_cache(maxsize=1)
def get_store() -> TracePilotStore:
    return TracePilotStore()


@lru_cache(maxsize=1)
def get_agent() -> InvestigationAgent:
    return InvestigationAgent(repository=CaseRepository(store=get_store()))


app = FastAPI(
    title="TracePilot Python Agent",
    version="0.3.0",
    description="LangChain tool-calling investigation with cited RAG, "
    "code-enforced contracts and SQLite run history.",
)


@app.get("/health")
def health() -> dict:
    agent = get_agent()
    provider = os.getenv("TRACEPILOT_PROVIDER", "offline").strip()
    return {
        "status": "ok",
        "provider": provider,
        "model_configured": bool(os.getenv("TRACEPILOT_MODEL")),
        "case_count": agent.repository.case_count,
        "knowledge_chunks": len(agent.knowledge_base.chunks),
        "run_count": get_store().run_count(),
        "persistence": "sqlite",
    }


@app.get("/v1/alerts")
def list_alerts() -> dict:
    agent = get_agent()
    store = get_store()
    alerts = []
    for case in agent.repository.list():
        alerts.append(
            {
                "alert_id": case.alert.id,
                "title": case.alert.title,
                "severity": case.alert.severity,
                "source": case.alert.source,
                "kind": case.alert.kind,
                "rule": case.alert.rule,
                "entity": case.alert.entity.model_dump(mode="json"),
                "run_count": store.run_count(case.alert.id),
                "has_ground_truth": case.ground_truth is not None,
            }
        )
    return {"alerts": alerts}


@app.post("/v1/triage")
def triage(request: TriageRequest) -> dict:
    try:
        result = get_agent().run(
            request.alert_id,
            provider=request.provider,
            use_rag=request.use_rag,
        )
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except LiveModelConfigurationError as error:
        raise HTTPException(status_code=503, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error

    stored = get_store().save_run(result)
    return decorate_run_detail(stored.model_dump(mode="json"))


@app.post("/v1/agent/alert-only")
def alert_only(request: TriageRequest) -> dict:
    try:
        result = get_agent().run_alert_only(
            request.alert_id,
            provider=request.provider,
        )
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except LiveModelConfigurationError as error:
        raise HTTPException(status_code=503, detail=str(error)) from error

    stored = get_store().save_run(result)
    return decorate_run_detail(stored.model_dump(mode="json"))


@app.post("/v1/cases/import")
def import_case(case: CaseRecord) -> dict:
    try:
        stored = get_agent().repository.add(case)
        return {
            "status": "imported",
            "alert_id": stored.alert.id,
            "case_count": get_agent().repository.case_count,
        }
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error


@app.get("/v1/alerts/{alert_id}/runs")
def list_runs(alert_id: str, limit: int = Query(default=20, ge=1, le=100)) -> dict:
    return {
        "alert_id": alert_id,
        "runs": [
            run.model_dump(mode="json") for run in get_store().list_runs(alert_id, limit)
        ],
    }


@app.get("/v1/runs/{run_id}")
def get_run(run_id: str) -> dict:
    payload = get_store().get_run(run_id)
    if not payload:
        raise HTTPException(status_code=404, detail=f"Unknown run_id: {run_id}")
    return decorate_run_detail(payload)


@app.post("/v1/runs/{run_id}/disposition")
def save_disposition(run_id: str, request: ReviewRequest) -> dict:
    review = ReviewRecord(
        decision=request.decision,
        note=request.note,
        reviewer=request.reviewer,
        reviewed_at=datetime.now(timezone.utc).isoformat(),
    )
    try:
        get_store().save_review(run_id, review)
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error
    payload = get_store().get_run(run_id)
    return decorate_run_detail(payload or {})


@app.get("/v1/knowledge/search")
def search_knowledge(
    query: str = Query(min_length=2, max_length=500),
    top_k: int = Query(default=3, ge=1, le=8),
) -> dict:
    hits = get_agent().knowledge_base.search(query, top_k=top_k)
    return {"query": query, "results": [hit.model_dump(mode="json") for hit in hits]}


@app.post("/v1/evaluate")
def evaluate(request: EvaluationRequest) -> dict:
    provider: Literal["offline", "live"] = request.provider or os.getenv(
        "TRACEPILOT_PROVIDER", "offline"
    )  # type: ignore[assignment]
    try:
        return run_comparison(
            provider=provider,
            limit=request.limit,
            use_rag=request.use_rag,
            dataset=request.dataset,
            full=request.full,
        )
    except LiveModelConfigurationError as error:
        raise HTTPException(status_code=503, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


if __name__ == "__main__":
    uvicorn.run(
        "tracepilot_agent.service:app",
        host="127.0.0.1",
        port=int(os.getenv("TRACEPILOT_API_PORT", "8001")),
        reload=False,
    )
