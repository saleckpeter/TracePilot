from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator


Verdict = Literal["malicious", "suspicious", "benign"]
Severity = Literal["critical", "high", "medium", "low"]
RunStatus = Literal["ok", "needs_review", "validation_failed", "execution_failed"]
FAILED_STATUSES: frozenset[str] = frozenset({"validation_failed", "execution_failed"})


class AlertEntity(BaseModel):
    user: str
    host: str
    ip: str


class Alert(BaseModel):
    id: str
    title: str
    description: str
    severity: Severity
    source: str
    kind: Literal["endpoint", "identity", "data"]
    rule: str
    business_context: str = ""
    tags: list[str] = Field(default_factory=list)
    entity: AlertEntity


class SecurityEvent(BaseModel):
    id: str
    timestamp: str
    source: str
    message: str
    details: dict[str, Any] = Field(default_factory=dict)
    raw: str = ""


class AssetContext(BaseModel):
    hostname: str
    owner: str = ""
    criticality: str = "medium"
    sensitive_data: list[str] = Field(default_factory=list)
    signals: list[str] = Field(default_factory=list)


class UserContext(BaseModel):
    display_name: str = ""
    department: str = ""
    privileged: bool = False
    mfa_enabled: bool = True


class IntelRecord(BaseModel):
    value: str
    type: str = "unknown"
    reputation: Literal["malicious", "trusted", "unknown"]
    confidence: float = Field(default=0.0, ge=0, le=1)
    labels: list[str] = Field(default_factory=list)
    summary: str = ""


class RelatedAlert(BaseModel):
    id: str
    title: str
    severity: Severity


class GroundTruth(BaseModel):
    verdict: Verdict
    reason: str


def unique_events(events: list[SecurityEvent]) -> list[SecurityEvent]:
    """Keep one snapshot per event ID, in the order first observed."""
    seen: dict[str, SecurityEvent] = {}
    for event in events:
        if not event.id.strip():
            raise ValueError("Event IDs cannot be blank")
        if event.id in seen and seen[event.id] != event:
            raise ValueError("Conflicting events share the same ID")
        seen.setdefault(event.id, event)
    return list(seen.values())


class CaseRecord(BaseModel):
    alert: Alert
    events: list[SecurityEvent] = Field(default_factory=list)
    asset: AssetContext | None = None
    user_context: UserContext | None = None
    intel: list[IntelRecord] = Field(default_factory=list)
    related_alerts: list[RelatedAlert] = Field(default_factory=list)
    ground_truth: GroundTruth | None = None

    _validate_events = field_validator("events")(unique_events)


class BenchmarkFile(BaseModel):
    version: int = 1
    cases: list[CaseRecord]

    @field_validator("cases")
    @classmethod
    def case_ids_must_be_unique(cls, cases: list[CaseRecord]) -> list[CaseRecord]:
        ids = [case.alert.id for case in cases]
        if len(ids) != len(set(ids)):
            raise ValueError("Benchmark case IDs must be unique")
        return cases

    @model_validator(mode="after")
    def benchmark_cases_require_labels(self) -> "BenchmarkFile":
        missing = [
            case.alert.id for case in self.cases if case.ground_truth is None
        ]
        if missing:
            raise ValueError(f"Benchmark cases missing ground truth: {missing}")
        return self


class CitationHit(BaseModel):
    source_id: str
    chunk_id: str
    title: str
    heading: str
    content: str
    score: float


class TriageOutput(BaseModel):
    verdict: Verdict
    confidence: float = Field(ge=0, le=1)
    risk_score: int = Field(ge=1, le=99)
    summary: str = Field(min_length=1)
    evidence_ids: list[str] = Field(default_factory=list)
    citation_ids: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    telemetry_gaps: list[str] = Field(default_factory=list)


class CitationValidation(BaseModel):
    valid_evidence_ids: list[str] = Field(default_factory=list)
    invalid_evidence_ids: list[str] = Field(default_factory=list)
    valid_citation_ids: list[str] = Field(default_factory=list)
    invalid_citation_ids: list[str] = Field(default_factory=list)
    out_of_scope_citation_ids: list[str] = Field(default_factory=list)
    semantic_support: Literal["not_assessed", "unverified", "scope_mismatch"] = "not_assessed"


class InvestigationCheck(BaseModel):
    """Code-enforced investigation requirements, independent of the prompt."""

    required_tools: list[str] = Field(default_factory=list)
    executed_tools: list[str] = Field(default_factory=list)
    successful_tools: list[str] = Field(default_factory=list)
    unknown_tools: list[str] = Field(default_factory=list)
    missing_tools: list[str] = Field(default_factory=list)
    failed_tools: list[dict[str, Any]] = Field(default_factory=list)
    evidence_linked: bool = False
    citations_valid: bool = True
    evidence_ids_valid: bool = True
    tool_budget_exceeded: bool = False
    repair_attempted: bool = False
    fact_status: str = "not_run"
    fact_conflicts: list[str] = Field(default_factory=list)
    fact_gaps: list[str] = Field(default_factory=list)
    conflict_evidence_ids: list[str] = Field(default_factory=list)
    knowledge_gap: bool = False
    issues: list[str] = Field(default_factory=list)


class AgentRunResult(BaseModel):
    run_id: str | None = None
    alert_id: str
    provider: Literal["offline", "live"]
    model: str
    use_rag: bool
    status: RunStatus = "ok"
    output: TriageOutput | None = None
    tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    tool_messages: list[dict[str, Any]] = Field(default_factory=list)
    available_evidence_ids: list[str] = Field(default_factory=list)
    available_citation_ids: list[str] = Field(default_factory=list)
    citation_validation: CitationValidation
    checks: InvestigationCheck | None = None
    review: "ReviewRecord | None" = None
    latency_ms: float = 0.0
    error: str | None = None


class ReviewRecord(BaseModel):
    run_id: str | None = None
    decision: Literal["confirm_agent", "mark_benign", "escalate"]
    note: str = ""
    reviewer: str = "analyst"
    reviewed_at: str


class ReviewRequest(BaseModel):
    decision: Literal["confirm_agent", "mark_benign", "escalate"]
    note: str = Field(default="", max_length=2000)
    reviewer: str = Field(default="analyst", min_length=1, max_length=64)


class RunSummary(BaseModel):
    run_id: str
    alert_id: str
    provider: str
    model: str
    status: str
    verdict: str | None = None
    risk_score: int | None = None
    created_at: str
    reviewed: bool = False


class TriageRequest(BaseModel):
    alert_id: str
    provider: Literal["offline", "live"] | None = None
    use_rag: bool = True


class EvaluationRequest(BaseModel):
    provider: Literal["offline", "live"] | None = None
    limit: int | None = Field(default=None, ge=1, le=100)
    use_rag: bool = True
    dataset: Literal["legacy", "contrastive"] = "legacy"
    full: bool = False
