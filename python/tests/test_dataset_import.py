from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from tracepilot_agent.dataset_import import (
    DatasetImportError,
    ImportConflictError,
    prepare_dataset_case,
)
from tracepilot_agent.schemas import CaseRecord


ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures" / "dataset_import"


def test_jsonl_adapter_dedups_and_strips_scoring_fields() -> None:
    source = FIXTURES / "sample_logs.jsonl"
    case, provenance = prepare_dataset_case(
        source,
        alert_id="ALT-IMPORT-JSONL",
        source_dataset="synthetic fixture",
        contains="WINWORD",
        kind="endpoint",
    )
    assert provenance["counts"] == {
        "raw_log_rows": 5,
        "valid_events": 5,
        "unique_events": 4,
        "duplicates_removed": 1,
        "selected_events": 3,
        "cases": 1,
        "independent_event_chains": 1,
    }
    assert [event.message for event in case.events][0].startswith("WINWORD.EXE")
    assert {event.source for event in case.events} == {"EDR", "Firewall"}
    assert all("other-host" not in event.message for event in case.events)
    serialized = case.model_dump_json()
    for leaked in ("MUST_NOT_LEAK", "must-not-leak", "label_reason", "expected_verdict", "scenario"):
        assert leaked not in serialized
    assert "ground_truth" not in " ".join(
        str(key) for event in case.events for key in event.details
    )
    assert case.ground_truth is None
    assert provenance["source_sha256"] == hashlib.sha256(source.read_bytes()).hexdigest()
    assert provenance["source_dataset"] == "synthetic fixture"
    assert provenance["parser_version"].startswith("tracepilot-dataset-import/")
    assert provenance["label_source"] == "unreviewed"
    assert provenance["review_status"] == "pending"
    assert provenance["correlation"]["subject_field"] == "host"
    assert provenance["correlation"]["subject_value"] == "fin-ws-02"
    assert len(provenance["event_provenance"]) == 3
    assert {item["source_event_id"] for item in provenance["event_provenance"]} == {
        "SRC-1001",
        "SRC-1002",
        "SRC-1003",
    }
    # Source metadata stays in the sidecar, not in the model-visible alert.
    assert "synthetic fixture" not in case.alert.model_dump_json()


def test_import_strips_case_and_camel_case_scoring_field_variants(tmp_path: Path) -> None:
    row = json.loads((FIXTURES / "sample_logs.jsonl").read_text(encoding="utf-8").splitlines()[0])
    row["event_id"] = "SRC-VARIANT-1"
    row["details"] = {
        "process_name": "WINWORD.EXE",
        "Label_Reason": "SYNTHETIC-SCORING-MARKER",
        "expectedVerdict": "SYNTHETIC-SCORING-MARKER",
        "nested": [{"Expected_Verdict": "SYNTHETIC-SCORING-MARKER", "keep_visible": "yes"}],
    }
    source = tmp_path / "variant.jsonl"
    source.write_text(json.dumps(row, ensure_ascii=False) + "\n", encoding="utf-8")
    case, provenance = prepare_dataset_case(
        source,
        alert_id="ALT-IMPORT-VARIANT",
        source_dataset="synthetic fixture",
        contains="WINWORD",
    )
    serialized = case.model_dump_json()
    assert "SYNTHETIC-SCORING-MARKER" not in serialized
    assert "Label_Reason" not in serialized
    assert "expectedVerdict" not in serialized
    assert "Expected_Verdict" not in serialized
    assert provenance["counts"]["cases"] == 1


def test_json_adapter_correlates_subject_window_and_keeps_details() -> None:
    case, provenance = prepare_dataset_case(
        FIXTURES / "sample_logs.json",
        alert_id="ALT-IMPORT-JSON",
        source_dataset="synthetic fixture",
        kind="identity",
        window_minutes=30,
    )
    assert provenance["input_format"] == "json"
    assert provenance["counts"]["selected_events"] == 2
    assert provenance["counts"]["cases"] == 1
    assert provenance["counts"]["independent_event_chains"] == 1
    assert all(event.details["auth_result"] == "success" for event in case.events)
    assert all("pair_id" not in event.details for event in case.events)
    assert [event.details["timestamp_timezone"] for event in case.events] == [
        "explicit",
        "explicit",
    ]
    assert case.alert.kind == "identity"


def test_csv_adapter_parses_details_json_and_keeps_unknown_context_unknown() -> None:
    case, provenance = prepare_dataset_case(
        FIXTURES / "sample_logs.csv",
        alert_id="ALT-IMPORT-CSV",
        source_dataset="synthetic fixture",
        input_format="csv",
        kind="data",
    )
    assert provenance["input_format"] == "csv"
    assert provenance["counts"]["raw_log_rows"] == 3
    assert provenance["counts"]["selected_events"] == 2
    assert case.events[0].details["signed_process"] is True
    assert case.events[1].details["sensitive_content"] is False
    assert "ground_truth" not in case.events[1].details
    assert "label" not in case.events[0].details
    assert case.asset is None and case.user_context is None and not case.intel
    assert case.alert.entity.ip == "192.0.2.30"
    # Unknown approvals/signatures are not silently invented in the alert.
    assert case.alert.business_context.count("未知") >= 1
    serialized = json.dumps(case.model_dump(mode="json"), ensure_ascii=False)
    assert "MUST_NOT_LEAK" not in serialized
    assert "malicious" not in serialized


def test_conflicting_source_event_id_raises() -> None:
    source = FIXTURES / "sample_logs.jsonl"
    lines = [json.loads(line) for line in source.read_text(encoding="utf-8").splitlines() if line.strip()]
    conflicting = dict(lines[0])
    conflicting["message"] = "same id but different content"
    path = FIXTURES.parent / "_should_not_be_created.jsonl"
    # Use pytest's tmp_path in the caller-facing API through a local file.
    import tempfile
    with tempfile.TemporaryDirectory(prefix="tracepilot-import-test-") as tmp:
        candidate = Path(tmp) / "conflict.jsonl"
        candidate.write_text(
            "\n".join(json.dumps(item, ensure_ascii=False) for item in (lines[0], conflicting)),
            encoding="utf-8",
        )
        with pytest.raises(ImportConflictError, match="conflicting content"):
            prepare_dataset_case(
                candidate,
                alert_id="ALT-CONFLICT",
                source_dataset="synthetic fixture",
                input_format="jsonl",
            )
    assert not path.exists()


def test_naive_timestamp_stays_unknown_and_timezone_aware_is_normalized() -> None:
    import tempfile
    with tempfile.TemporaryDirectory(prefix="tracepilot-import-naive-") as tmp:
        source = Path(tmp) / "logs.jsonl"
        source.write_text(
            json.dumps(
                {
                    "event_id": "NAIVE-1",
                    "timestamp": "2026-12-01 10:00:00",
                    "host": "h",
                    "message": "no timezone",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        case, provenance = prepare_dataset_case(
            source,
            alert_id="ALT-NAIVE",
            source_dataset="synthetic",
            input_format="jsonl",
        )
        assert case.events[0].details["timestamp_timezone"] == "unknown"
        assert not case.events[0].timestamp.endswith("Z")
        assert provenance["inherited_context"]["timezone"].startswith("per event")


def test_import_cli_rebuilds_case_and_provenance(tmp_path: Path) -> None:
    output = tmp_path / "out" / "case.json"
    env = {**os.environ, "PYTHONPATH": str(ROOT / "python"), "PYTHONIOENCODING": "utf-8"}
    completed = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "import_dataset_case.py"),
            "--input",
            str(FIXTURES / "sample_logs.csv"),
            "--output",
            str(output),
            "--alert-id",
            "ALT-CLI-IMPORT",
            "--source-dataset",
            "synthetic fixture",
            "--input-format",
            "csv",
            "--kind",
            "data",
            "--window-minutes",
            "10",
        ],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert output.is_file()
    provenance_path = output.with_suffix(".provenance.json")
    assert provenance_path.is_file()
    case = CaseRecord.model_validate_json(output.read_text(encoding="utf-8"))
    assert case.alert.id == "ALT-CLI-IMPORT"
    provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
    assert provenance["counts"]["cases"] == 1
    assert provenance["counts"]["independent_event_chains"] == 1
    assert provenance["counts"]["selected_events"] == 2


def test_import_missing_columns_or_empty_selection_fails_explicitly(tmp_path: Path) -> None:
    source = tmp_path / "bad.jsonl"
    source.write_text('{"host":"h","message":"missing timestamp"}\n', encoding="utf-8")
    with pytest.raises(DatasetImportError, match="timestamp is required"):
        prepare_dataset_case(
            source, alert_id="ALT-BAD", source_dataset="synthetic", input_format="jsonl"
        )
