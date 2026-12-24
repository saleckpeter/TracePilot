from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tracepilot_agent.attack_data import parse_windows_text, prepare_case
from tracepilot_agent.repository import CaseRepository
from tracepilot_agent.schemas import CaseRecord
from tracepilot_agent.service import app
from tracepilot_agent.store import TracePilotStore
from tracepilot_agent.agent import InvestigationAgent


RECORD = """12/09/2020 11:21:53 AM
LogName=System
SourceName=Microsoft-Windows-Service Control Manager
EventCode=7045
ComputerName=win-dc.test
User=NOT_TRANSLATED
RecordNumber=84021
Message=A service was installed in the system.

Service Name:  Example Service
Service File Name:  C:\\Program Files\\windows_service.exe
Service Start Type:  auto start
Service Account:  LocalSystem
"""


def _prepare(tmp_path: Path, text: str = RECORD, **kwargs):
    source = tmp_path / "windows-system.log"
    source.write_text(text, encoding="utf-8")
    return prepare_case(
        source,
        alert_id="ALT-EXT-TEST-001",
        contains="Example Service",
        source_url="https://example.test/public.log",
        **kwargs,
    )


def test_conversion_preserves_facts_without_inventing_context(tmp_path: Path) -> None:
    case, provenance = _prepare(tmp_path)
    event = case.events[0]
    assert event.timestamp == "2020-12-09T11:21:53"
    assert event.details["timestamp_timezone"] == "unknown"
    assert event.details["service_file_name"] == r"C:\Program Files\windows_service.exe"
    assert "Service Account:  LocalSystem" in event.raw
    assert case.alert.entity.ip == "unknown"
    assert case.asset is None and case.user_context is None
    assert not case.intel and case.ground_truth is None
    assert "signals" not in event.details
    assert provenance["parsed_events"] == provenance["imported_events"] == 1
    assert len(provenance["source_sha256"]) == 64
    assert CaseRecord.model_validate_json(case.model_dump_json()).events[0].id == event.id
    assert _prepare(tmp_path)[0].events[0].id == event.id


def test_lfs_pointer_is_not_treated_as_log() -> None:
    with pytest.raises(ValueError, match="Git LFS pointer"):
        parse_windows_text("version https://git-lfs.github.com/spec/v1\noid sha256:abc\n")


def test_unmatched_filter_and_bad_checksum_fail_explicitly(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="No matching events"):
        _prepare(tmp_path, RECORD.replace("Example Service", "Other Service"))
    with pytest.raises(ValueError, match="SHA256 mismatch"):
        _prepare(tmp_path, expected_sha256="0" * 64)


def test_multi_host_input_requires_explicit_selection(tmp_path: Path) -> None:
    text = RECORD + RECORD.replace("win-dc.test", "other-host.test")
    with pytest.raises(ValueError, match="multiple hosts"):
        _prepare(tmp_path, text)
    case, provenance = _prepare(tmp_path, text, host="win-dc.test")
    assert case.alert.entity.host == "win-dc.test"
    assert provenance["parsed_events"] == 2 and len(case.events) == 1


def test_converted_case_can_be_imported_and_persisted(tmp_path: Path) -> None:
    case, _ = _prepare(tmp_path)
    store = TracePilotStore(tmp_path / "import-test.db")
    agent = InvestigationAgent(repository=CaseRepository(store=store))
    # Service helpers are cached functions rather than FastAPI dependencies.
    from unittest.mock import patch

    with patch("tracepilot_agent.service.get_agent", return_value=agent), patch(
        "tracepilot_agent.service.get_store", return_value=store
    ), TestClient(app) as client:
        response = client.post("/v1/cases/import", json=case.model_dump(mode="json"))
        assert response.status_code == 200
        assert response.json()["alert_id"] == case.alert.id
        alerts = client.get("/v1/alerts").json()["alerts"]
        assert any(item["alert_id"] == case.alert.id for item in alerts)
        assert client.post("/v1/cases/import", json=case.model_dump(mode="json")).status_code == 409

    reopened = CaseRepository(store=TracePilotStore(tmp_path / "import-test.db"))
    reopened.load()
    assert reopened.get(case.alert.id).events[0].raw == case.events[0].raw
