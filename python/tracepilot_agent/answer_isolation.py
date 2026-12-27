"""Helpers for proving scoring labels never reach model-visible requests."""

from __future__ import annotations

import json
import re
import secrets
from typing import Any, Iterable, Mapping

from .tool_context import message_text


FORBIDDEN_SCORING_FIELDS = frozenset(
    {
        "ground_truth",
        "expected_verdict",
        "expected_verdicts",
        "label_reason",
        "key_evidence_ids",
        "expected_citations",
        "pair_id",
        "review_status",
        "acceptable_citations",
        "evidence_sufficiency",
        "reviewer",
        "label_source",
        "human_confirmed",
    }
)

# Broader set used when validating a *case input object*. These names are
# scoring/hint metadata if they appear as case fields, but some words (for
# example "verdict") are legitimately present in the model's output contract
# and therefore must not be scanned in all outbound prose.
CASE_FORBIDDEN_KEYS = FORBIDDEN_SCORING_FIELDS | frozenset(
    {
        "expected_change",
        "verdict",
        "answer",
        "recommended_answer",
        "scenario",
        "scenario_name",
        "case_label",
        "playbook_refs",
    }
)

# Raw-log import additionally drops generic label columns. IntelRecord.labels
# is a legitimate observable field, so that generic name is not rejected when
# validating an already-built case model.
IMPORT_FORBIDDEN_KEYS = CASE_FORBIDDEN_KEYS | frozenset(
    {"label", "labels", "case_id", "test_case_id"}
)


class AnswerLeakError(AssertionError):
    pass


def field_name_fingerprint(name: Any) -> str:
    """Normalize snake_case, camelCase, case and separators for safety checks."""
    text = str(name).strip()
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", text)
    text = re.sub(r"[^0-9A-Za-z\u4e00-\u9fff]+", "_", text).strip("_").lower()
    return text.replace("_", "")


def is_forbidden_field_name(
    name: Any, forbidden_fields: Iterable[str] = FORBIDDEN_SCORING_FIELDS
) -> bool:
    target = field_name_fingerprint(name)
    return any(field_name_fingerprint(field) == target for field in forbidden_fields)


def new_answer_marker() -> str:
    return "TRACEPILOT-ANSWER-MARKER-" + secrets.token_hex(12).upper()


def find_forbidden_keys(
    payload: Any,
    *,
    path: str = "",
    forbidden_fields: Iterable[str] = FORBIDDEN_SCORING_FIELDS,
) -> list[str]:
    """Return paths whose mapping key is a scoring/annotation field."""
    forbidden = set(forbidden_fields)
    forbidden_fingerprints = {field_name_fingerprint(field) for field in forbidden}
    found: list[str] = []
    if isinstance(payload, Mapping):
        for key, value in payload.items():
            child = f"{path}.{key}" if path else str(key)
            if field_name_fingerprint(key) in forbidden_fingerprints:
                found.append(child)
            found.extend(find_forbidden_keys(value, path=child, forbidden_fields=forbidden))
    elif isinstance(payload, (list, tuple)):
        for index, item in enumerate(payload):
            found.extend(find_forbidden_keys(item, path=f"{path}[{index}]", forbidden_fields=forbidden))
    elif hasattr(payload, "model_dump"):
        found.extend(
            find_forbidden_keys(
                payload.model_dump(mode="json"),
                path=path,
                forbidden_fields=forbidden,
            )
        )
    return found


def outbound_message_text(messages: Iterable[Any]) -> str:
    """Serialize exactly the content, tool calls and metadata sent to a model."""
    chunks: list[str] = []
    for message in messages:
        kind = getattr(message, "type", type(message).__name__)
        chunks.append(f"<{kind}>")
        try:
            chunks.append(message_text(message.content))
        except Exception:
            chunks.append(str(getattr(message, "content", "")))
        tool_calls = getattr(message, "tool_calls", None) or []
        if tool_calls:
            chunks.append(json.dumps(tool_calls, ensure_ascii=False, sort_keys=True, default=str))
        additional = getattr(message, "additional_kwargs", None) or {}
        if additional:
            chunks.append(json.dumps(additional, ensure_ascii=False, sort_keys=True, default=str))
        response = getattr(message, "response_metadata", None) or {}
        if response and kind in {"human", "system"}:
            chunks.append(json.dumps(response, ensure_ascii=False, sort_keys=True, default=str))
        chunks.append(f"</{kind}>")
    return "\n".join(chunks)


def assert_outbound_clean(
    messages: Iterable[Any],
    *,
    answer_marker: str | None = None,
    forbidden_field_names: Iterable[str] | None = None,
) -> str:
    """Raise AnswerLeakError if a scoring marker/field appears in model input."""
    text = outbound_message_text(messages)
    forbidden = list(forbidden_field_names or FORBIDDEN_SCORING_FIELDS)
    leaked = [field for field in forbidden if field in text]
    if answer_marker and answer_marker in text:
        leaked.append("answer_marker")
    if leaked:
        raise AnswerLeakError(
            "Scoring material reached a model-visible message: " + ", ".join(leaked)
        )
    return text


def find_case_input_forbidden_fields(case: Any) -> list[str]:
    """Return recursive forbidden keys in model-visible case material.

    The top-level ``ground_truth`` slot is the label store; it is excluded from
    model input everywhere. Nested scoring metadata is never legitimate case
    material and is rejected rather than silently sent to a tool.
    """
    payload = case.model_dump(mode="json", exclude={"ground_truth"})
    return find_forbidden_keys(payload, forbidden_fields=CASE_FORBIDDEN_KEYS)


def assert_case_input_clean(case: Any) -> None:
    violations = find_case_input_forbidden_fields(case)
    if violations:
        raise ValueError(
            "Case contains forbidden scoring metadata in model-visible input: "
            + ", ".join(violations[:10])
        )
