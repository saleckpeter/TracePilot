from __future__ import annotations

import json
from pathlib import Path

import pytest

from tracepilot_agent.annotation import (
    AnnotationBook,
    LabelRecord,
    export_blind_review_packet,
    merge_review_submissions,
    transition_label,
)
from tracepilot_agent.contrastive import CONTRASTIVE_CASES_PATH, load_contrastive_labels
from tracepilot_agent.repository import CaseRepository
from tracepilot_agent.schemas import GroundTruth
from tracepilot_agent.splits import (
    SplitError,
    build_manifest_for_dataset,
    case_ids_for_split,
)


def test_legacy_status_mapping_and_ai_cannot_promote() -> None:
    record = LabelRecord(
        case_id="CASE-1",
        expected_verdict="benign",
        review_status="draft_unreviewed",
        label_source="author_draft",
    )
    assert record.review_status == "draft"
    suggestion = transition_label(
        record,
        action="suggest",
        actor="model-helper",
        actor_type="ai",
        expected_verdict="malicious",
        reason="assistant proposal",
    )
    assert suggestion.review_status == "draft"
    assert suggestion.label_source == "ai_suggestion"
    assert suggestion.human_confirmed is False
    with pytest.raises(ValueError, match="explicit_confirmation"):
        transition_label(
            suggestion,
            action="approve",
            actor="analyst",
            actor_type="human",
            expected_verdict="malicious",
            explicit_confirmation=False,
        )
    with pytest.raises(ValueError, match="human actor"):
        transition_label(
            suggestion,
            action="approve",
            actor="model-helper",
            actor_type="ai",
            expected_verdict="malicious",
            explicit_confirmation=True,
        )
    approved = transition_label(
        suggestion,
        action="approve",
        actor="analyst",
        actor_type="human",
        expected_verdict="malicious",
        explicit_confirmation=True,
        reason="reviewed raw evidence",
    )
    assert approved.review_status == "approved"
    assert approved.human_confirmed is True
    assert approved.reviewer == "analyst"
    assert approved.version == 3
    assert len(approved.history) == 2
    assert approved.history[-1].action == "approve"


def test_approved_requires_explicit_human_history_and_verdict() -> None:
    with pytest.raises(ValueError, match="approved labels require"):
        LabelRecord(
            case_id="CASE-2",
            expected_verdict="malicious",
            review_status="approved",
            reviewer="analyst",
            human_confirmed=True,
        )
    with pytest.raises(ValueError, match="human_confirmed"):
        LabelRecord(
            case_id="CASE-2",
            expected_verdict="malicious",
            review_status="approved",
            reviewer="analyst",
            human_confirmed=False,
        )
    with pytest.raises(ValueError, match="AI-generated"):
        LabelRecord(
            case_id="CASE-2",
            expected_verdict="malicious",
            review_status="approved",
            label_source="ai_suggestion",
            reviewer="analyst",
            human_confirmed=True,
        )
    book = AnnotationBook(
        [
            LabelRecord(
                case_id="CASE-3",
                expected_verdict="benign",
                review_status="draft",
                label_source="author_draft",
            )
        ],
        dataset_id="test",
    )
    availability = book.availability()
    assert availability["status"] == "unavailable"
    assert availability["approved_count"] == 0
    assert any("no_approved_labels" == item for item in availability["reasons"])
    assert book.eligible_ids(formal=True) == set()
    assert book.eligible_ids(formal=False) == {"CASE-3"}


def test_blind_review_packet_has_no_predictions_labels_or_other_reviewer_opinions() -> None:
    repo = CaseRepository(CONTRASTIVE_CASES_PATH, require_labels=False)
    repo.load()
    case = repo.list()[0].model_copy(deep=True)
    case.ground_truth = GroundTruth(verdict="malicious", reason="ANSWER-MARKER-XYZ")
    packet = export_blind_review_packet(
        [case],
        dataset_id="draft-dataset",
        reviewer_slot="reviewer-a",
        instructions="blind review",
    )
    serialized = json.dumps(packet, ensure_ascii=False)
    for token in (
        "ANSWER-MARKER-XYZ",
        "ground_truth",
        "expected_verdict",
        "label_reason",
        "key_evidence_ids",
        "pair_id",
        "review_status",
        "predicted",
        "recommendation",
    ):
        assert token not in serialized
    assert packet["records"][0]["case_id"] == case.alert.id
    assert "ground_truth" not in packet["records"][0]["input"]
    assert "expected_verdict" not in packet["records"][0]


def test_two_independent_reviews_disagree_then_explicit_adjudication() -> None:
    submissions = [
        {
            "schema_version": "tracepilot-review-submission/1.0",
            "dataset_id": "blind-v1",
            "reviewer_slot": "a",
            "records": [
                {
                    "case_id": "CASE-1",
                    "expected_verdict": "benign",
                    "label_source": "human_review",
                    "label_reason": "A thinks benign",
                    "review_status": "reviewed",
                    "reviewer": "analyst-a",
                }
            ],
        },
        {
            "schema_version": "tracepilot-review-submission/1.0",
            "dataset_id": "blind-v1",
            "reviewer_slot": "b",
            "records": [
                {
                    "case_id": "CASE-1",
                    "expected_verdict": "suspicious",
                    "label_source": "human_review",
                    "label_reason": "B thinks suspicious",
                    "review_status": "reviewed",
                    "reviewer": "analyst-b",
                }
            ],
        },
    ]
    merged = merge_review_submissions(submissions, expected_case_ids=["CASE-1"])
    record = merged["records"][0]
    assert record["review_status"] == "disputed"
    assert record["expected_verdict"] is None
    assert {opinion["reviewer"] for opinion in record["opinions"]} == {
        "analyst-a",
        "analyst-b",
    }
    # Agreement is still only "reviewed", never automatic approval.
    same = [
        {
            **submission,
            "records": [
                {
                    **submission["records"][0],
                    "expected_verdict": "suspicious",
                }
            ],
        }
        for submission in submissions
    ]
    agreed = merge_review_submissions(same, expected_case_ids=["CASE-1"])["records"][0]
    assert agreed["review_status"] == "reviewed"
    assert agreed["expected_verdict"] == "suspicious"
    # Adjudication uses the same explicit-confirmation transition path.
    draft = LabelRecord(
        case_id="CASE-1",
        expected_verdict="suspicious",
        review_status="draft",
        label_source="human_review",
    )
    adjudicated = transition_label(
        draft,
        action="adjudicate",
        actor="arbitrator",
        actor_type="human",
        expected_verdict="suspicious",
        reason="B's evidence wins",
        explicit_confirmation=True,
    )
    assert adjudicated.review_status == "approved"
    assert adjudicated.reviewer == "arbitrator"


def test_split_manifests_are_deterministic_group_aware_and_pair_preserving() -> None:
    first = build_manifest_for_dataset("contrastive", seed=20261225)
    second = build_manifest_for_dataset("contrastive", seed=20261225)
    assert first["splits"] == second["splits"]
    assert first["checks"]["all_cases_assigned_once"] is True
    assert first["checks"]["pair_integrity"] is True
    assert first["checks"]["cross_split_pair_count"] == 0
    assert first["checks"]["cross_split_near_duplicate_count"] == 0
    assert first["checks"]["cross_split_exact_duplicate_count"] == 0
    assert first["checks"]["pair_count"] == 12
    assign = {}
    for split, payload in first["splits"].items():
        for case_id in payload["case_ids"]:
            assert case_id not in assign
            assign[case_id] = split
    labels = load_contrastive_labels()
    for pair in labels["pairs"]:
        assert assign[pair["alert_ids"]["base"]] == assign[pair["alert_ids"]["changed"]]
    assert first["eligibility"]["formal_classification_available"] is False
    all_ids = case_ids_for_split(first, "full")
    assert len(all_ids) == 24
    assert case_ids_for_split(first, "dev") <= all_ids
    with pytest.raises(SplitError):
        case_ids_for_split(first, "not-a-split")


def test_split_seed_changes_assignment_but_invariants_hold() -> None:
    a = build_manifest_for_dataset("legacy", seed=1)
    b = build_manifest_for_dataset("legacy", seed=2)
    assert a["splits"] != b["splits"]
    for manifest in (a, b):
        assert manifest["checks"]["all_cases_assigned_once"] is True
        assert manifest["checks"]["all_splits_non_empty"] is True
