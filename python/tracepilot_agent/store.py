"""SQLite persistence for imported cases, investigation runs and analyst reviews."""

from __future__ import annotations

import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .schemas import AgentRunResult, CaseRecord, ReviewRecord, RunSummary

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "tracepilot.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    alert_id TEXT PRIMARY KEY,
    payload TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'import',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    status TEXT NOT NULL,
    verdict TEXT,
    risk_score INTEGER,
    use_rag INTEGER NOT NULL,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_runs_alert
    ON runs (alert_id, created_at DESC);

CREATE TABLE IF NOT EXISTS reviews (
    run_id TEXT PRIMARY KEY,
    decision TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    reviewer TEXT NOT NULL,
    reviewed_at TEXT NOT NULL
);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class TracePilotStore:
    """Thin SQLite wrapper; every call opens a short-lived connection."""

    def __init__(self, path: str | Path | None = None):
        raw = path or os.getenv("TRACEPILOT_DB_PATH") or DEFAULT_DB_PATH
        self.path = Path(raw)
        self._is_memory = str(raw) == ":memory:"
        self._memory_connection: sqlite3.Connection | None = None
        self._ensure_schema()

    # ------------------------------------------------------------- connection

    def _connect(self) -> sqlite3.Connection:
        if self._is_memory:
            if self._memory_connection is None:
                self._memory_connection = sqlite3.connect(":memory:")
                self._memory_connection.row_factory = sqlite3.Row
                self._memory_connection.executescript(SCHEMA)
            return self._memory_connection
        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA busy_timeout=5000")
        return connection

    def _ensure_schema(self) -> None:
        connection = self._connect()
        connection.executescript(SCHEMA)
        connection.commit()
        if not self._is_memory:
            connection.close()

    # ------------------------------------------------------------------ cases

    def save_case(self, case: CaseRecord, *, source: str = "import") -> None:
        connection = self._connect()
        try:
            connection.execute(
                """
                INSERT INTO cases (alert_id, payload, source, created_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(alert_id) DO UPDATE SET
                    payload = excluded.payload,
                    source = excluded.source
                """,
                (
                    case.alert.id,
                    case.model_dump_json(),
                    source,
                    _now(),
                ),
            )
            connection.commit()
        finally:
            if not self._is_memory:
                connection.close()

    def list_cases(self) -> list[CaseRecord]:
        connection = self._connect()
        try:
            rows = connection.execute(
                "SELECT payload FROM cases ORDER BY created_at ASC"
            ).fetchall()
        finally:
            if not self._is_memory:
                connection.close()
        return [CaseRecord.model_validate_json(row["payload"]) for row in rows]

    def get_case(self, alert_id: str) -> CaseRecord | None:
        connection = self._connect()
        try:
            row = connection.execute(
                "SELECT payload FROM cases WHERE alert_id = ?", (alert_id,)
            ).fetchone()
        finally:
            if not self._is_memory:
                connection.close()
        return CaseRecord.model_validate_json(row["payload"]) if row else None

    def case_count(self) -> int:
        connection = self._connect()
        try:
            row = connection.execute("SELECT COUNT(*) AS n FROM cases").fetchone()
        finally:
            if not self._is_memory:
                connection.close()
        return int(row["n"]) if row else 0

    # ------------------------------------------------------------------- runs

    def save_run(self, result: AgentRunResult) -> AgentRunResult:
        run_id = result.run_id or f"RUN-{uuid.uuid4().hex[:12]}"
        stored = result.model_copy(update={"run_id": run_id})
        verdict = stored.output.verdict if stored.output else None
        risk = stored.output.risk_score if stored.output else None
        connection = self._connect()
        try:
            connection.execute(
                """
                INSERT OR REPLACE INTO runs
                    (run_id, alert_id, provider, model, status, verdict,
                     risk_score, use_rag, payload, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    stored.alert_id,
                    stored.provider,
                    stored.model,
                    stored.status,
                    verdict,
                    risk,
                    int(stored.use_rag),
                    stored.model_dump_json(),
                    _now(),
                ),
            )
            connection.commit()
        finally:
            if not self._is_memory:
                connection.close()
        return stored

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        connection = self._connect()
        try:
            row = connection.execute(
                """
                SELECT r.payload, r.created_at, v.decision, v.note,
                       v.reviewer, v.reviewed_at, v.run_id AS review_run_id
                FROM runs r
                LEFT JOIN reviews v ON v.run_id = r.run_id
                WHERE r.run_id = ?
                """,
                (run_id,),
            ).fetchone()
        finally:
            if not self._is_memory:
                connection.close()
        if not row:
            return None
        payload = json.loads(row["payload"])
        payload["created_at"] = row["created_at"]
        payload["review"] = (
            {
                "run_id": row["review_run_id"],
                "decision": row["decision"],
                "note": row["note"],
                "reviewer": row["reviewer"],
                "reviewed_at": row["reviewed_at"],
            }
            if row["decision"]
            else None
        )
        return payload

    def list_runs(self, alert_id: str, limit: int = 20) -> list[RunSummary]:
        connection = self._connect()
        try:
            rows = connection.execute(
                """
                SELECT r.run_id, r.alert_id, r.provider, r.model, r.status,
                       r.verdict, r.risk_score, r.created_at,
                       (v.run_id IS NOT NULL) AS reviewed
                FROM runs r
                LEFT JOIN reviews v ON v.run_id = r.run_id
                WHERE r.alert_id = ?
                ORDER BY r.created_at DESC
                LIMIT ?
                """,
                (alert_id, limit),
            ).fetchall()
        finally:
            if not self._is_memory:
                connection.close()
        return [
            RunSummary(
                run_id=row["run_id"],
                alert_id=row["alert_id"],
                provider=row["provider"],
                model=row["model"],
                status=row["status"],
                verdict=row["verdict"],
                risk_score=row["risk_score"],
                created_at=row["created_at"],
                reviewed=bool(row["reviewed"]),
            )
            for row in rows
        ]

    def run_count(self, alert_id: str | None = None) -> int:
        connection = self._connect()
        try:
            if alert_id:
                row = connection.execute(
                    "SELECT COUNT(*) AS n FROM runs WHERE alert_id = ?",
                    (alert_id,),
                ).fetchone()
            else:
                row = connection.execute("SELECT COUNT(*) AS n FROM runs").fetchone()
        finally:
            if not self._is_memory:
                connection.close()
        return int(row["n"]) if row else 0

    # ----------------------------------------------------------------- reviews

    def save_review(self, run_id: str, review: ReviewRecord) -> None:
        connection = self._connect()
        try:
            row = connection.execute(
                "SELECT payload, status FROM runs WHERE run_id = ?", (run_id,)
            ).fetchone()
            if not row:
                raise KeyError(f"Unknown run_id: {run_id}")
            run_payload = json.loads(row["payload"])
            if review.decision == "confirm_agent" and (
                not run_payload.get("output")
                or row["status"] in {"validation_failed", "execution_failed"}
            ):
                raise ValueError(
                    "Cannot confirm_agent for a run without a validated output"
                )
            connection.execute(
                """
                INSERT INTO reviews (run_id, decision, note, reviewer, reviewed_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(run_id) DO UPDATE SET
                    decision = excluded.decision,
                    note = excluded.note,
                    reviewer = excluded.reviewer,
                    reviewed_at = excluded.reviewed_at
                """,
                (
                    run_id,
                    review.decision,
                    review.note,
                    review.reviewer,
                    review.reviewed_at,
                ),
            )
            connection.commit()
        finally:
            if not self._is_memory:
                connection.close()
