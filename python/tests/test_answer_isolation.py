from __future__ import annotations

import json
from typing import Any

from langchain_core.messages import BaseMessage, HumanMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from pydantic import PrivateAttr

from tracepilot_agent.agent import InvestigationAgent
from tracepilot_agent.answer_isolation import (
    AnswerLeakError,
    assert_outbound_clean,
    find_forbidden_keys,
    new_answer_marker,
    outbound_message_text,
)
from tracepilot_agent.models import OfflineTriageChatModel
from tracepilot_agent.schemas import GroundTruth


def _content(message: BaseMessage) -> str:
    content = message.content
    if isinstance(content, str):
        return content
    return "\n".join(
        block if isinstance(block, str) else str(block.get("text", ""))
        for block in content
    )


class CapturingRepairModel(OfflineTriageChatModel):
    """Runs the real offline tool loop and forces one repair to expose that prompt."""

    _captured: list[list[BaseMessage]] = PrivateAttr(default_factory=list)

    def _generate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: Any = None,
        **kwargs: Any,
    ) -> ChatResult:
        self._captured.append(list(messages))
        result = super()._generate(messages, stop=stop, run_manager=run_manager, **kwargs)
        generation = result.generations[0]
        message = generation.message
        is_repair = any(
            isinstance(item, HumanMessage)
            and "上一轮输出没有通过校验" in _content(item)
            for item in messages
        )
        if not message.tool_calls and not is_repair:
            payload = json.loads(_content(message))
            payload["citation_ids"] = ["KB-CAPTURE-NOT-RETURNED"]
            repaired = message.model_copy(
                update={"content": json.dumps(payload, ensure_ascii=False)}
            )
            result = ChatResult(generations=[ChatGeneration(message=repaired)])
        return result

    @property
    def captured(self) -> list[list[BaseMessage]]:
        return self._captured


def test_real_send_path_never_contains_scoring_fields_or_answer_marker() -> None:
    marker = new_answer_marker()
    agent = InvestigationAgent()
    case = agent.repository.get("ALT-PY-001").model_copy(deep=True)
    case.alert.id = "PROBE-ISOLATION-001"
    case.ground_truth = GroundTruth(
        verdict="malicious",
        reason=(
            f"{marker} expected_verdict label_reason key_evidence_ids "
            "pair_id review_status"
        ),
    )
    agent.repository.add(case)
    capture_model = CapturingRepairModel()
    result = agent.run(
        case.alert.id,
        provider="offline",
        use_rag=True,
        chat_model=capture_model,
        model_name="capture-probe",
    )
    assert result.checks is not None and result.checks.repair_attempted is True
    assert result.status == "ok"
    flat = [message for call in capture_model.captured for message in call]
    assert len(capture_model.captured) >= 3
    text = assert_outbound_clean(flat, answer_marker=marker)
    assert "ALERT_JSON:" in text
    assert "PROBE-ISOLATION-001" in text
    assert "EV-PY-001-01" in text
    assert "上一轮输出没有通过校验" in text  # the repair message is captured too
    for forbidden in (
        "ground_truth",
        "expected_verdict",
        "label_reason",
        "key_evidence_ids",
        "expected_citations",
        "pair_id",
        "review_status",
    ):
        assert forbidden not in text


def test_outbound_guard_detects_marker_and_nested_forbidden_keys() -> None:
    marker = new_answer_marker()
    messages = [HumanMessage(content=f"ALERT_JSON: {{\"note\":\"{marker}\"}}")]
    try:
        assert_outbound_clean(messages, answer_marker=marker)
    except AnswerLeakError as error:
        assert "answer_marker" in str(error)
    else:
        raise AssertionError("expected an answer-leak failure")
    assert find_forbidden_keys({"a": {"ground_truth": {"verdict": "benign"}}}) == [
        "a.ground_truth"
    ]
    assert "ALERT_JSON:" in outbound_message_text([HumanMessage(content="ALERT_JSON: {}")])


def test_contrastive_case_payload_does_not_carry_the_v2_label_book() -> None:
    # V2 labels live in a separate file; the runnable case must not include them.
    from tracepilot_agent.contrastive import CONTRASTIVE_CASES_PATH, load_contrastive_labels
    from tracepilot_agent.repository import CaseRepository

    repo = CaseRepository(CONTRASTIVE_CASES_PATH, require_labels=False)
    repo.load()
    labels = load_contrastive_labels()
    pair = labels["pairs"][0]
    for side in ("base", "changed"):
        case = repo.get(pair["alert_ids"][side])
        payload = case.model_dump(mode="json")
        assert payload.get("ground_truth") is None
        serialized_tools_text = json.dumps(payload, ensure_ascii=False)
        for field in (
            "expected_verdict",
            "label_reason",
            "key_evidence_ids",
            "pair_id",
            "review_status",
            "expected_citations",
            "acceptable_citations",
        ):
            assert field not in serialized_tools_text
