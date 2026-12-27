"""Regression cases for hard evidence and the limits of citation ID validation."""
import pytest

from tracepilot_agent import models
from tracepilot_agent.agent import InvestigationAgent
from tracepilot_agent.evaluation import deterministic_baseline
from tracepilot_agent.facts import audit_facts
from tracepilot_agent.schemas import CitationHit

APPROVED = ["signed_process", "approved_automation", "trusted_destination"]


@pytest.mark.parametrize("text", [
    "signed=false", "APPROVED = no", "trusted_destination=0",
    '{"sensitive_content": true}', 'dlp_status="matched"',
])
def test_adverse_log_is_a_veto_not_a_malicious_verdict(text):
    event = {"id": "trace-1", "raw": text, "message": text, "details": {}}
    audit = audit_facts(alert_kind="endpoint", events=[event], signals=APPROVED)
    assert len(audit.conflicts) == 1
    assert audit.conflict_evidence_ids == ["trace-1"]
    assert models._decide(APPROVED, audit) == "suspicious"


@pytest.mark.parametrize("text", [
    "unsigned=false preapproved=false sensitive_content=trueish",
    "dlp_status=not_matched signed=true sensitive_content=false",
    "https://example.invalid/?signed=false",
    "no sensitive data detected",
])
def test_raw_text_cannot_supply_missing_structured_clearance(text):
    audit = audit_facts(alert_kind="data", signals=APPROVED,
                        events=[{"id": "x", "raw": text, "details": {}}])
    assert audit.status == "incomplete"
    assert not audit.conflicts
    assert "sensitive_content_unknown" in audit.issue_codes


def test_raw_dlp_conflict_overrides_clean_flag_in_both_paths():
    agent = InvestigationAgent()
    case = agent.repository.get("ALT-PY-004").model_copy(deep=True)
    case.alert.id = "raw-dlp-probe"
    case.ground_truth = None
    event = case.events[0]
    event.details["sensitive_content"] = False
    event.raw = "dlp sensitive_content=true"
    agent.repository.add(case)
    assert deterministic_baseline(case).output.verdict == "suspicious"
    result = agent.run(case.alert.id, provider="offline")
    assert result.output.verdict == "suspicious"
    assert result.checks.fact_status == "conflicted"
    assert event.id in result.checks.conflict_evidence_ids


@pytest.mark.parametrize("repair_succeeds", [True, False])
def test_valid_off_topic_id_must_be_corrected_or_reviewed(monkeypatch, repair_succeeds):
    agent = InvestigationAgent()
    hits = []
    for source in ("DATA-TRANSFER-PLAYBOOK", "IDENTITY-PLAYBOOK"):
        chunk = next(c for c in agent.knowledge_base.chunks if c.source_id == source)
        hits.append(CitationHit(**vars(chunk), score=1))
    monkeypatch.setattr(agent.knowledge_base, "search", lambda query, top_k: hits)
    original = models._agent_output
    attempts = []

    def answer(*args, **kwargs):
        value = original(*args, **kwargs)
        attempts.append(value["citation_ids"])
        if not repair_succeeds or len(attempts) == 1:
            value["citation_ids"] = [hits[0].chunk_id]
        return value

    monkeypatch.setattr(models, "_agent_output", answer)
    run = agent.run("ALT-PY-002", provider="offline")
    validation = run.citation_validation
    assert attempts == [[hits[1].chunk_id]] * 2
    assert run.checks.repair_attempted
    assert not validation.invalid_citation_ids
    if repair_succeeds:
        assert run.status == "ok"
        assert validation.semantic_support == "unverified"
        assert validation.valid_citation_ids == [hits[1].chunk_id]
    else:
        assert run.status == "needs_review"
        assert "citation_domain_mismatch" in run.checks.issues
        assert validation.semantic_support == "scope_mismatch"
        assert validation.out_of_scope_citation_ids == [hits[0].chunk_id]
