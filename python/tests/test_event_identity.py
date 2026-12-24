from copy import deepcopy

import pytest
from fastapi.testclient import TestClient

from tracepilot_agent.repository import CaseRepository
from tracepilot_agent.service import app, get_agent, get_store


def test_identical_events_are_deduplicated_and_distinct_ids_are_preserved():
    case = CaseRepository().get("ALT-PY-004").model_copy(deep=True)
    first = case.events[0]
    case.events.extend([deepcopy(first), first.model_copy(update={"id": "EV-OTHER"})])
    case.alert.id = "TEST-DEDUPLICATE"
    validated = type(case).model_validate(case.model_dump())
    assert [e.id for e in validated.events] == [first.id, "EV-OTHER"]
    saved = CaseRepository().add(case)
    assert [e.id for e in saved.events] == [first.id, "EV-OTHER"]


@pytest.mark.parametrize("reverse", [False, True])
def test_conflicting_event_ids_are_rejected_before_persistence(reverse):
    case = CaseRepository().get("ALT-PY-004").model_dump(mode="json")
    alert_id = case["alert"]["id"] = f"TEST-CONFLICT-{reverse}"
    conflicting = deepcopy(case["events"][0])
    conflicting["details"]["sensitive_content"] = "different value"
    case["events"].append(conflicting)
    if reverse:
        case["events"].reverse()
    response = TestClient(app).post("/v1/cases/import", json=case)
    assert response.status_code == 422
    assert "Conflicting events" in response.text
    assert all(c.alert.id != alert_id for c in get_store().list_cases())
    with pytest.raises(KeyError):
        get_agent().repository.get(alert_id)


def test_blank_event_id_is_rejected():
    case = CaseRepository().get("ALT-PY-004")
    case.events[0].id = " "
    case.alert.id = "TEST-BLANK-ID"
    with pytest.raises(ValueError, match="blank"):
        CaseRepository().add(case)
