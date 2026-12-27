"""Label lifecycle, blind-review packets, disagreement and arbitration records.

No model call is needed here.  Legacy ``draft_unreviewed`` labels are mapped to
``draft`` without editing the original files.  Formal classification metrics in
the experiment harness only accept records with ``review_status == "approved"``
and an explicit human confirmation event.
"""

from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Iterable, Literal, Mapping, Sequence

from pydantic import BaseModel, Field, field_validator, model_validator

from .schemas import CaseRecord, Verdict


REVIEW_STATUSES = ("pending", "draft", "reviewed", "disputed", "approved")
STATUS_COMPATIBILITY = {
    "draft_unreviewed": "draft",
    "pending": "pending",
    "draft": "draft",
    "reviewed": "reviewed",
    "disputed": "disputed",
    "approved": "approved",
}
AI_LABEL_SOURCES = frozenset(
    {"ai", "ai_suggestion", "model_suggestion", "model", "llm", "ai_draft"}
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def normalize_review_status(value: Any) -> str:
    """Map legacy V2 statuses into the new lifecycle and reject unknown values."""
    text = str(value or "pending").strip()
    if text not in STATUS_COMPATIBILITY:
        raise ValueError(
            f"Unknown review_status {text!r}; expected one of {sorted(STATUS_COMPATIBILITY)}"
        )
    return STATUS_COMPATIBILITY[text]


class ReviewEvent(BaseModel):
    version: int = Field(ge=1)
    timestamp: str
    actor: str = Field(min_length=1)
    actor_type: Literal["human", "ai", "system", "import"]
    action: str
    from_status: str | None = None
    to_status: str
    reason: str = ""


class LabelRecord(BaseModel):
    """One case label and its append-only review history.

    The first nine fields mirror the checklist's suggested independent-label
    record.  Version/history/confirmation fields make AI suggestions and human
    approval distinguishable.
    """

    case_id: str = Field(min_length=1)
    expected_verdict: Verdict | None = None
    label_source: str = "unreviewed"
    label_reason: str = ""
    key_evidence_ids: list[str] = Field(default_factory=list)
    acceptable_citations: list[str] = Field(default_factory=list)
    evidence_sufficiency: Literal["sufficient", "insufficient", "unknown"] | None = None
    review_status: Literal["pending", "draft", "reviewed", "disputed", "approved"] = "pending"
    reviewer: str | None = None
    human_confirmed: bool = False
    version: int = Field(default=1, ge=1)
    history: list[ReviewEvent] = Field(default_factory=list)

    @field_validator("review_status", mode="before")
    @classmethod
    def _map_status(cls, value: Any) -> str:
        return normalize_review_status(value)

    @model_validator(mode="after")
    def _enforce_lifecycle(self) -> "LabelRecord":
        source = self.label_source.strip().casefold()
        if source in AI_LABEL_SOURCES and self.review_status not in {"pending", "draft"}:
            raise ValueError(
                "AI-generated label suggestions can only be pending or draft; "
                "they can never be reviewed/approved by themselves"
            )
        if self.review_status == "approved":
            if self.expected_verdict is None:
                raise ValueError("approved labels require expected_verdict")
            if not self.reviewer or not self.reviewer.strip():
                raise ValueError("approved labels require a named human reviewer")
            if not self.human_confirmed:
                raise ValueError(
                    "approved labels require explicit human_confirmed=true"
                )
            if source in AI_LABEL_SOURCES:
                raise ValueError("approved labels cannot come from an AI label source")
            has_human_approval = any(
                event.actor_type == "human"
                and event.to_status == "approved"
                and event.action in {"approve", "adjudicate"}
                for event in self.history
            )
            if not has_human_approval:
                raise ValueError(
                    "approved labels require a human approve/adjudicate history event"
                )
        if self.review_status == "reviewed" and not self.reviewer:
            raise ValueError("reviewed labels require a named reviewer")
        return self


class BlindCaseInput(BaseModel):
    case_id: str
    input: dict[str, Any]


class BlindReviewPacket(BaseModel):
    schema_version: Literal["tracepilot-blind-review/1.0"] = "tracepilot-blind-review/1.0"
    dataset_id: str
    reviewer_slot: str = Field(min_length=1)
    created_at: str
    instructions: str
    records: list[BlindCaseInput]


class ReviewSubmissionRecord(BaseModel):
    case_id: str
    expected_verdict: Verdict
    label_source: str = "human_review"
    label_reason: str = ""
    key_evidence_ids: list[str] = Field(default_factory=list)
    acceptable_citations: list[str] = Field(default_factory=list)
    evidence_sufficiency: Literal["sufficient", "insufficient", "unknown"] | None = None
    review_status: Literal["reviewed", "disputed"] = "reviewed"
    reviewer: str = Field(min_length=1)


class ReviewSubmission(BaseModel):
    schema_version: Literal["tracepilot-review-submission/1.0"] = (
        "tracepilot-review-submission/1.0"
    )
    dataset_id: str
    reviewer_slot: str
    submitted_at: str = Field(default_factory=_utc_now)
    records: list[ReviewSubmissionRecord]

    @field_validator("records")
    @classmethod
    def _unique_case_ids(cls, records: list[ReviewSubmissionRecord]) -> list[ReviewSubmissionRecord]:
        ids = [item.case_id for item in records]
        if len(ids) != len(set(ids)):
            raise ValueError("review submission has duplicate case IDs")
        return records


class MergedReview(BaseModel):
    case_id: str
    expected_verdict: Verdict | None = None
    label_source: str = "human_review"
    label_reason: str = ""
    key_evidence_ids: list[str] = Field(default_factory=list)
    acceptable_citations: list[str] = Field(default_factory=list)
    evidence_sufficiency: Literal["sufficient", "insufficient", "unknown"] | None = None
    review_status: Literal["reviewed", "disputed"] = "reviewed"
    reviewer: str | None = None
    opinions: list[ReviewSubmissionRecord] = Field(default_factory=list)
    disagreement: str = ""


class MergedReviewDocument(BaseModel):
    schema_version: Literal["tracepilot-merged-review/1.0"] = (
        "tracepilot-merged-review/1.0"
    )
    dataset_id: str
    merged_at: str = Field(default_factory=_utc_now)
    records: list[MergedReview]


def label_record_from_legacy(case: CaseRecord) -> LabelRecord:
    """Expose legacy benchmark labels as provisional drafts without modifying files."""
    verdict = case.ground_truth.verdict if case.ground_truth else None
    return LabelRecord(
        case_id=case.alert.id,
        expected_verdict=verdict,
        label_source="legacy_benchmark" if verdict else "unreviewed",
        label_reason=case.ground_truth.reason if case.ground_truth else "",
        review_status="draft" if verdict else "pending",
        reviewer=None,
    )


def load_contrastive_annotations(labels_payload: Mapping[str, Any]) -> dict[str, LabelRecord]:
    """Convert V2 pair labels to per-case draft records (read-only view)."""
    records: dict[str, LabelRecord] = {}
    status = normalize_review_status(labels_payload.get("label_status", "draft_unreviewed"))
    pairs = labels_payload.get("pairs", [])
    if not isinstance(pairs, list):
        raise ValueError("labels pairs must be a list")
    seen_pair_ids: set[str] = set()
    seen_case_ids: set[str] = set()
    for pair in pairs:
        if not isinstance(pair, Mapping):
            raise ValueError("each pair label must be an object")
        pair_id = str(pair.get("pair_id") or "")
        if not pair_id:
            raise ValueError("every pair label requires a non-empty pair_id")
        if pair_id in seen_pair_ids:
            raise ValueError(
                f"Duplicate pair_id {pair_id!r}; refusing to pick one pair definition by input order"
            )
        seen_pair_ids.add(pair_id)
        alert_ids = pair.get("alert_ids")
        expected_verdicts = pair.get("expected_verdicts")
        if not isinstance(alert_ids, Mapping) or not isinstance(expected_verdicts, Mapping):
            raise ValueError(f"Pair {pair_id!r} needs alert_ids and expected_verdicts objects")
        for side in ("base", "changed"):
            case_id = str(alert_ids.get(side) or "")
            verdict = expected_verdicts.get(side)
            if not case_id:
                raise ValueError(f"Pair {pair_id!r} has no alert_id for side {side!r}")
            if case_id in seen_case_ids:
                raise ValueError(
                    f"Duplicate or conflicting pair label for alert_id {case_id!r}; "
                    "the same case cannot be assigned by two pair records"
                )
            seen_case_ids.add(case_id)
            if verdict not in {"malicious", "suspicious", "benign"}:
                raise ValueError(
                    f"Pair {pair_id!r} side {side!r} needs an expected verdict; got {verdict!r}"
                )
            record = LabelRecord(
                case_id=case_id,
                expected_verdict=verdict,
                label_source="author_draft",
                label_reason=str(pair.get("label_reason") or ""),
                key_evidence_ids=[
                    str(item) for item in (pair.get("key_evidence_ids") or {}).get(side, [])
                ],
                acceptable_citations=[str(item) for item in pair.get("playbook_refs", [])],
                evidence_sufficiency="unknown",
                review_status=status,
                reviewer=None,
                history=[],
            )
            # Keep the pair id in the record source for traceability only.  It is
            # never exported into a blind packet or sent to a model.
            record.label_source = f"author_draft:{pair_id}"
            records[case_id] = record
    return records


def annotation_document(
    records: Iterable[LabelRecord], *, dataset_id: str
) -> dict[str, Any]:
    return {
        "schema_version": "tracepilot-annotations/1.0",
        "dataset_id": dataset_id,
        "status_compatibility": STATUS_COMPATIBILITY,
        "records": [record.model_dump(mode="json") for record in records],
    }


class AnnotationBook:
    """In-memory annotation book with status counts and explicit approval gating."""

    def __init__(self, records: Iterable[LabelRecord], *, dataset_id: str):
        self.dataset_id = dataset_id
        built: dict[str, LabelRecord] = {}
        for record in records:
            if record.case_id in built:
                raise ValueError(
                    f"Duplicate annotation record for case_id {record.case_id!r}; "
                    "refusing to let a later record silently overwrite an earlier one"
                )
            built[record.case_id] = record
        self._records = built

    @classmethod
    def from_document(
        cls, payload: Mapping[str, Any] | Sequence[Mapping[str, Any]], *, dataset_id: str | None = None
    ) -> "AnnotationBook":
        if isinstance(payload, Mapping):
            raw_records = payload.get("records", [])
            resolved_dataset = str(dataset_id or payload.get("dataset_id") or "unspecified")
        else:
            raw_records = payload
            resolved_dataset = dataset_id or "unspecified"
        records = [LabelRecord.model_validate(item) for item in raw_records]
        return cls(records, dataset_id=resolved_dataset)

    def get(self, case_id: str) -> LabelRecord | None:
        return self._records.get(case_id)

    def records(self) -> list[LabelRecord]:
        return list(self._records.values())

    def counts(self) -> dict[str, int]:
        counts = {status: 0 for status in REVIEW_STATUSES}
        for record in self._records.values():
            counts[record.review_status] += 1
        return counts

    def eligible_ids(self, *, formal: bool) -> set[str]:
        if formal:
            return {
                case_id
                for case_id, record in self._records.items()
                if record.review_status == "approved"
                and record.human_confirmed
                and record.expected_verdict is not None
            }
        return {
            case_id
            for case_id, record in self._records.items()
            if record.expected_verdict is not None
        }

    def availability(self, case_ids: Iterable[str] | None = None) -> dict[str, Any]:
        selected = set(case_ids) if case_ids is not None else None
        records = [
            record
            for case_id, record in self._records.items()
            if selected is None or case_id in selected
        ]
        counts = {status: 0 for status in REVIEW_STATUSES}
        for record in records:
            counts[record.review_status] += 1
        approved = [
            record
            for record in records
            if record.review_status == "approved"
            and record.human_confirmed
            and record.expected_verdict is not None
        ]
        missing = [record.case_id for record in records if record.review_status == "pending"]
        unconfirmed = [
            record.case_id
            for record in records
            if record.review_status in {"draft", "reviewed", "disputed"}
        ]
        reasons: list[str] = []
        if not approved:
            reasons.append("no_approved_labels")
        if missing:
            reasons.append(f"{len(missing)}_pending_without_verdict")
        if unconfirmed:
            reasons.append(f"{len(unconfirmed)}_draft_or_unconfirmed_excluded_from_formal")
        return {
            "status": "available" if approved else "unavailable",
            "approved_count": len(approved),
            "counts": counts,
            "excluded": {
                "pending_without_verdict": missing,
                "draft_or_unconfirmed": unconfirmed,
            },
            "reasons": reasons,
        }

    def document(self) -> dict[str, Any]:
        return annotation_document(self.records(), dataset_id=self.dataset_id)


def _new_event(
    record: LabelRecord,
    *,
    actor: str,
    actor_type: str,
    action: str,
    from_status: str,
    to_status: str,
    reason: str = "",
) -> ReviewEvent:
    return ReviewEvent(
        version=record.version + 1,
        timestamp=_utc_now(),
        actor=actor,
        actor_type=actor_type,  # type: ignore[arg-type]
        action=action,
        from_status=from_status,
        to_status=to_status,
        reason=reason,
    )


def transition_label(
    record: LabelRecord,
    *,
    action: Literal["suggest", "review", "dispute", "approve", "adjudicate"],
    actor: str,
    actor_type: Literal["human", "ai", "system", "import"] = "human",
    reason: str = "",
    expected_verdict: Verdict | None = None,
    label_reason: str | None = None,
    key_evidence_ids: list[str] | None = None,
    acceptable_citations: list[str] | None = None,
    evidence_sufficiency: Literal["sufficient", "insufficient", "unknown"] | None = None,
    explicit_confirmation: bool = False,
) -> LabelRecord:
    """Apply one state transition and preserve every prior version in history."""
    if not actor.strip():
        raise ValueError("actor is required")
    before = record.model_copy(deep=True)
    if action == "suggest":
        if actor_type != "ai":
            raise ValueError("suggest is reserved for AI-produced draft suggestions")
        target = "draft"
        new_source = "ai_suggestion"
        human_confirmed = False
        reviewer = None
    elif action == "review":
        if actor_type != "human":
            raise ValueError("a human reviewer is required for review")
        target = "reviewed"
        new_source = "human_review"
        human_confirmed = False
        reviewer = actor
    elif action == "dispute":
        if actor_type != "human":
            raise ValueError("a human reviewer is required to record a dispute")
        target = "disputed"
        new_source = "human_review"
        human_confirmed = False
        reviewer = actor
    elif action in {"approve", "adjudicate"}:
        if actor_type != "human" or not explicit_confirmation:
            raise ValueError(
                "approval/adjudication requires a human actor and explicit_confirmation=true"
            )
        target = "approved"
        new_source = "human_adjudication" if action == "adjudicate" else "human_review"
        reviewer = actor
        human_confirmed = True
    else:
        raise ValueError(f"Unknown action: {action}")

    merged_verdict = expected_verdict if expected_verdict is not None else before.expected_verdict
    if target == "approved" and merged_verdict is None:
        raise ValueError("approval requires expected_verdict")
    event = _new_event(
        before,
        actor=actor,
        actor_type=actor_type,
        action=action,
        from_status=before.review_status,
        to_status=target,
        reason=reason,
    )
    updated = before.model_copy(
        deep=True,
        update={
            "expected_verdict": merged_verdict,
            "label_source": new_source,
            "label_reason": before.label_reason if label_reason is None else label_reason,
            "key_evidence_ids": before.key_evidence_ids if key_evidence_ids is None else key_evidence_ids,
            "acceptable_citations": (
                before.acceptable_citations
                if acceptable_citations is None
                else acceptable_citations
            ),
            "evidence_sufficiency": (
                before.evidence_sufficiency
                if evidence_sufficiency is None
                else evidence_sufficiency
            ),
            "review_status": target,
            "reviewer": reviewer,
            "human_confirmed": human_confirmed,
            "version": before.version + 1,
            "history": [*before.history, event],
        },
    )
    return LabelRecord.model_validate(updated.model_dump(mode="json"))


def _strip_forbidden_for_review(value: Any) -> Any:
    """Remove scoring fields from case input used in a blind packet."""
    forbidden = {
        "ground_truth",
        "expected_verdict",
        "expected_verdicts",
        "expected_change",
        "label_reason",
        "key_evidence_ids",
        "expected_citations",
        "pair_id",
        "review_status",
        "acceptable_citations",
        "evidence_sufficiency",
        "reviewer",
        "label_source",
    }
    if isinstance(value, Mapping):
        return {
            key: _strip_forbidden_for_review(item)
            for key, item in value.items()
            if str(key) not in forbidden
        }
    if isinstance(value, list):
        return [_strip_forbidden_for_review(item) for item in value]
    return value


def build_case_input_for_review(case: CaseRecord) -> dict[str, Any]:
    """Return only case material a reviewer may see, explicitly without labels."""
    dumped = case.model_dump(mode="json", exclude={"ground_truth"})
    return _strip_forbidden_for_review(dumped)


def export_blind_review_packet(
    cases: Sequence[CaseRecord],
    *,
    dataset_id: str,
    reviewer_slot: str,
    instructions: str = "",
) -> dict[str, Any]:
    """Create a packet with no predictions, recommendations or previous reviews."""
    ids = [case.alert.id for case in cases]
    if len(ids) != len(set(ids)):
        raise ValueError("Case IDs must be unique for a blind review packet")
    if not reviewer_slot.strip():
        raise ValueError("reviewer_slot is required")
    packet = BlindReviewPacket(
        dataset_id=dataset_id,
        reviewer_slot=reviewer_slot,
        created_at=_utc_now(),
        instructions=instructions
        or (
            "Only review the case input below. Do not open model outputs or other "
            "reviewers' opinions. Return a ReviewSubmission file with your own verdict, "
            "reason, key evidence IDs and acceptable citation IDs."
        ),
        records=[
            BlindCaseInput(case_id=case.alert.id, input=build_case_input_for_review(case))
            for case in cases
        ],
    )
    return packet.model_dump(mode="json")


def merge_review_submissions(
    submissions: Sequence[Mapping[str, Any]],
    *,
    expected_case_ids: Iterable[str],
) -> dict[str, Any]:
    """Merge independent reviews without promoting agreement to formal approval.

    Same verdict -> ``reviewed``; different verdict -> ``disputed``.  Only an
    explicit human ``approve``/``adjudicate`` transition can produce ``approved``.
    """
    parsed: list[ReviewSubmission] = [
        ReviewSubmission.model_validate(item) for item in submissions
    ]
    if not parsed:
        raise ValueError("at least one review submission is required")
    dataset_ids = {item.dataset_id for item in parsed}
    if len(dataset_ids) != 1:
        raise ValueError("review submissions must belong to the same dataset_id")
    expected = list(dict.fromkeys(expected_case_ids))
    by_case: dict[str, list[ReviewSubmissionRecord]] = {case_id: [] for case_id in expected}
    for submission in parsed:
        for record in submission.records:
            if record.case_id not in by_case:
                raise ValueError(f"Unexpected case_id in submission: {record.case_id}")
            if any(
                old.reviewer == record.reviewer for old in by_case[record.case_id]
            ):
                raise ValueError(
                    f"Duplicate reviewer {record.reviewer!r} for case {record.case_id}"
                )
            by_case[record.case_id].append(record)
    merged_records: list[MergedReview] = []
    for case_id in expected:
        opinions = by_case[case_id]
        if not opinions:
            merged_records.append(
                MergedReview(
                    case_id=case_id,
                    review_status="disputed",
                    disagreement="no_reviewer_submission",
                )
            )
            continue
        verdicts = {item.expected_verdict for item in opinions}
        if len(verdicts) > 1:
            merged_records.append(
                MergedReview(
                    case_id=case_id,
                    expected_verdict=None,
                    review_status="disputed",
                    disagreement="reviewer_verdicts_disagree",
                    opinions=opinions,
                )
            )
        else:
            first = opinions[0]
            merged_records.append(
                MergedReview(
                    case_id=case_id,
                    expected_verdict=first.expected_verdict,
                    label_source="human_review",
                    label_reason=first.label_reason,
                    key_evidence_ids=list(
                        dict.fromkeys(i for item in opinions for i in item.key_evidence_ids)
                    ),
                    acceptable_citations=list(
                        dict.fromkeys(i for item in opinions for i in item.acceptable_citations)
                    ),
                    evidence_sufficiency=(
                        "insufficient"
                        if any(
                            item.evidence_sufficiency == "insufficient"
                            for item in opinions
                        )
                        else first.evidence_sufficiency
                    ),
                    review_status="reviewed",
                    reviewer=",".join(item.reviewer for item in opinions),
                    opinions=opinions,
                )
            )
    document = MergedReviewDocument(
        dataset_id=next(iter(dataset_ids)), records=merged_records
    )
    return document.model_dump(mode="json")


def load_annotation_file(
    path: Path, *, fallback_records: Iterable[LabelRecord] | None = None
) -> AnnotationBook:
    """Load an annotation document, or a labels-like JSON file with ``pairs``."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, Mapping) and "pairs" in raw:
        records = load_contrastive_annotations(raw)
        return AnnotationBook(records.values(), dataset_id=str(raw.get("dataset_id") or "unspecified"))
    if isinstance(raw, Mapping) and "records" in raw:
        return AnnotationBook.from_document(raw)
    if isinstance(raw, list):
        return AnnotationBook.from_document(raw)
    if fallback_records is not None:
        return AnnotationBook(fallback_records, dataset_id="unspecified")
    raise ValueError("Annotation file must contain records or pairs")


def write_annotation_document(path: Path, book: AnnotationBook) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(book.document(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
