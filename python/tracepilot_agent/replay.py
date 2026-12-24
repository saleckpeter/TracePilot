"""Read-only replay views derived from a persisted run payload (no model calls)."""
from __future__ import annotations

from copy import deepcopy
import json
from typing import Any

from .tool_context import ALERT_SCOPED_TOOLS, KNOWN_TOOLS, RAG_TOOL


def _result_error(payload: dict[str, Any]) -> bool:
    if payload.get("ok") is False:
        return True
    if payload.get("error") not in (None, "", False):
        return True
    return str(payload.get("status") or "").strip().lower() in {
        "error", "failed", "failure", "timeout", "timed_out"
    }


def _accepted_messages(
    run: dict[str, Any],
) -> list[tuple[dict[str, Any], dict[str, Any], dict[str, Any] | None]]:
    calls = {
        str(call.get("id")): call
        for call in (run.get("tool_calls") or [])
        if isinstance(call, dict) and call.get("id")
    }
    accepted: list[tuple[dict[str, Any], dict[str, Any], dict[str, Any] | None]] = []
    for message in run.get("tool_messages") or []:
        if not isinstance(message, dict):
            continue
        if message.get("accepted") is False:
            continue
        call_id = str(message.get("tool_call_id") or "")
        tool_name = str(message.get("tool_name") or "")
        payload = message.get("result")
        if not isinstance(payload, dict) or tool_name not in KNOWN_TOOLS:
            continue
        call = calls.get(call_id)
        if call is None:
            continue
        if str(call.get("name") or "") != tool_name:
            continue
        args = call.get("args") if isinstance(call.get("args"), dict) else {}
        if (
            tool_name in ALERT_SCOPED_TOOLS
            and str(args.get("alert_id") or "") != str(run.get("alert_id") or "")
        ):
            continue
        if _result_error(payload):
            continue
        if tool_name in ALERT_SCOPED_TOOLS:
            alert = payload.get("alert")
            nested_id = alert.get("id") if isinstance(alert, dict) else None
            if any(value is not None and value != run.get("alert_id")
                   for value in (nested_id, payload.get("alert_id"))):
                continue
        accepted.append((message, payload, call))
    return accepted


def _event_snapshot(
    alert_id: str, event: dict[str, Any], tool_call_id: str
) -> dict[str, Any] | None:
    evidence_id = str(event.get("id") or "")
    if not evidence_id:
        return None
    details = event.get("details") if isinstance(event.get("details"), dict) else {}
    return {
        "evidence_id": evidence_id,
        "alert_id": alert_id,
        "kind": "event",
        "source": str(event.get("source") or "telemetry"),
        "timestamp": event.get("timestamp"),
        "message": str(event.get("message") or ""),
        "raw": str(event.get("raw") or ""),
        "details": details,
        "tool_call_id": tool_call_id,
    }


def _context_snapshot(
    evidence_id: str, kind: str, source: str, message: str, data: Any, tool_call_id: str
) -> dict[str, Any]:
    return {
        "evidence_id": evidence_id,
        "alert_id": None,
        "kind": kind,
        "source": source,
        "timestamp": None,
        "message": message,
        "raw": json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2),
        "details": data,
        "tool_call_id": tool_call_id,
    }


def build_evidence_snapshots(run: dict[str, Any]) -> list[dict[str, Any]]:
    alert_id = str(run.get("alert_id") or "")
    accepted = _accepted_messages(run)
    snapshots: dict[str, dict[str, Any]] = {}
    alert_user = ""
    for message, payload, _call in accepted:
        if message.get("tool_name") == "search_telemetry":
            alert = payload.get("alert")
            if isinstance(alert, dict):
                entity = alert.get("entity")
                if isinstance(entity, dict) and entity.get("user"):
                    alert_user = str(entity["user"])
            for event in payload.get("events") or []:
                if not isinstance(event, dict):
                    continue
                snapshot = _event_snapshot(
                    alert_id, event, str(message.get("tool_call_id") or "")
                )
                if snapshot is not None:
                    snapshots.setdefault(snapshot["evidence_id"], snapshot)

    for message, payload, _call in accepted:
        if message.get("tool_name") != "get_entity_context":
            continue
        tool_call_id = str(message.get("tool_call_id") or "")
        asset = payload.get("asset")
        if isinstance(asset, dict) and asset.get("hostname"):
            evidence_id = f"ASSET-{asset['hostname']}"
            snapshot = _context_snapshot(
                evidence_id,
                "asset",
                "asset_context",
                f"资产上下文：{asset['hostname']}",
                asset,
                tool_call_id,
            )
            snapshot["alert_id"] = alert_id
            snapshots.setdefault(evidence_id, snapshot)
        user_context = payload.get("user_context")
        if isinstance(user_context, dict) and alert_user:
            evidence_id = f"USER-{alert_user}"
            snapshot = _context_snapshot(
                evidence_id,
                "user",
                "user_context",
                f"账号上下文：{alert_user}",
                user_context,
                tool_call_id,
            )
            snapshot["alert_id"] = alert_id
            snapshots.setdefault(evidence_id, snapshot)
        for record in payload.get("intel") or []:
            if not isinstance(record, dict) or not record.get("value"):
                continue
            evidence_id = f"TI-{record['value']}"
            snapshot = _context_snapshot(
                evidence_id,
                "intel",
                "threat_intel",
                f"威胁情报：{record['value']} ({record.get('reputation', 'unknown')})",
                record,
                tool_call_id,
            )
            snapshot["alert_id"] = alert_id
            snapshots.setdefault(evidence_id, snapshot)
    return list(snapshots.values())


def build_retrieval_hits(
    run: dict[str, Any], final_citation_ids: list[str],
) -> list[dict[str, Any]]:
    accepted = _accepted_messages(run)
    hits: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    cited = set(final_citation_ids)
    for message, payload, call in accepted:
        if message.get("tool_name") != RAG_TOOL:
            continue
        query = str(
            payload.get("query")
            or (call.get("args") or {}).get("query")
            or ""
        )
        tool_call_id = str(message.get("tool_call_id") or "")
        for result in payload.get("results") or []:
            if not isinstance(result, dict) or not result.get("chunk_id"):
                continue
            chunk_id = str(result["chunk_id"])
            key = (tool_call_id, chunk_id)
            if key in seen:
                continue
            seen.add(key)
            hit = {**result, "query": query, "tool_call_id": tool_call_id}
            hit["cited_in_final"] = chunk_id in cited
            hits.append(hit)
    return hits


def decorate_run_detail(run: dict[str, Any]) -> dict[str, Any]:
    """Return a detached run payload augmented with replay-only views."""
    payload = deepcopy(run)
    output = payload.get("output") if isinstance(payload.get("output"), dict) else None
    cited_evidence_ids = [str(item) for item in (output or {}).get("evidence_ids", [])]
    cited_citation_ids = [str(item) for item in (output or {}).get("citation_ids", [])]
    snapshots = build_evidence_snapshots(payload)
    snapshot_ids = {str(item["evidence_id"]) for item in snapshots}
    missing_snapshot_ids = [
        evidence_id for evidence_id in cited_evidence_ids if evidence_id not in snapshot_ids
    ]
    hits = build_retrieval_hits(payload, cited_citation_ids)
    accepted = _accepted_messages(payload)
    accepted_rag = [
        message for message, _payload, _call in accepted
        if message.get("tool_name") == RAG_TOOL
    ]
    rag_called = any(
        isinstance(call, dict) and call.get("name") == RAG_TOOL
        for call in (payload.get("tool_calls") or [])
    )
    if not payload.get("use_rag"):
        retrieval_status = "disabled"
    elif accepted_rag:
        retrieval_status = "matched" if hits else "no_match"
    elif rag_called:
        retrieval_status = "failed"
    elif payload.get("tool_messages"):
        retrieval_status = "not_attempted"
    else:
        retrieval_status = "unavailable"

    if output is None:
        snapshot_coverage = "no_output"
    elif not cited_evidence_ids:
        snapshot_coverage = "no_evidence_ids"
    elif not missing_snapshot_ids:
        snapshot_coverage = "complete"
    elif len(missing_snapshot_ids) == len(cited_evidence_ids):
        snapshot_coverage = "missing"
    else:
        snapshot_coverage = "partial"

    payload["evidence_snapshots"] = snapshots
    payload["missing_evidence_snapshot_ids"] = missing_snapshot_ids
    payload["snapshot_coverage"] = snapshot_coverage
    payload["retrieval_hits"] = hits
    payload["retrieval_status"] = retrieval_status
    return payload
