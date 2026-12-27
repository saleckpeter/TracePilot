"""Import small static log files into unlabelled, reviewable TracePilot cases.

The original Windows text importer in :mod:`tracepilot_agent.attack_data` is
kept unchanged.  This module reuses its Windows parser and adds JSON, JSONL and
CSV adapters around the same ``CaseRecord`` model.  Provenance is written to a
sidecar manifest and is never put into the alert, events, tools or prompts.

The importer deliberately constructs a generic alert.  A dataset or scenario
name must not become a model-visible hint, and an audit row is never labelled
as an attack or a complete investigation.
"""

from __future__ import annotations

import argparse
from collections import OrderedDict
import csv
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Iterable, Mapping

from .attack_data import parse_windows_text
from .answer_isolation import (
    IMPORT_FORBIDDEN_KEYS as FORBIDDEN_MODEL_FIELDS,
    is_forbidden_field_name,
)
from .schemas import Alert, AlertEntity, CaseRecord, SecurityEvent


PARSER_VERSION = "tracepilot-dataset-import/1.0"

SOURCE_MANIFEST_FIELDS = frozenset(
    {
        "source_dataset",
        "source_file",
        "source_url",
        "source_sha256",
        "source_event_id",
        "original_timestamp",
        "parser_version",
        "imported_at",
        "raw",
        "details",
        "details_json",
    }
)

# Aliases are matched case-insensitively after stripping whitespace.  EventID in
# exported Windows CSV is the event *code*, not a globally unique record id.
CORE_ALIASES: dict[str, tuple[str, ...]] = {
    "event_id": (
        "event_id",
        "source_event_id",
        "recordnumber",
        "record_number",
        "event_record_id",
        "id",
    ),
    "timestamp": (
        "timestamp",
        "@timestamp",
        "time",
        "timecreated",
        "timestamp_utc",
        "ts",
    ),
    "host": ("host", "hostname", "computer", "computername", "host_name"),
    "user": (
        "user",
        "username",
        "user_name",
        "subjectusername",
        "account",
        "user.name",
    ),
    "ip": ("ip", "ip_address", "ipaddress", "source_ip", "client_ip"),
    "source": ("source", "sourcename", "logname", "channel", "provider", "source_name"),
    "message": ("message", "description", "summary", "msg"),
    "event_code": ("event_code", "eventcode", "eventid", "event_id_code"),
}

_MISSING_VALUES = {"", "unknown", "none", "null", "n/a", "na", "not_translated", "未知", "—"}


class DatasetImportError(ValueError):
    """Raised when an input cannot be safely converted into a case."""


class ImportConflictError(DatasetImportError):
    """Raised when one source event id maps to conflicting event content."""


@dataclass(frozen=True)
class ParsedLogRecord:
    row_number: int
    original_timestamp: Any
    event_dt: datetime
    timestamp_aware: bool
    source_event_id: str | None
    host: str | None
    user: str | None
    ip: str | None
    source: str
    message: str
    details: dict[str, Any]
    raw: str
    fingerprint: str

    @property
    def timestamp(self) -> str:
        if self.timestamp_aware:
            return self.event_dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        return self.event_dt.isoformat(timespec="seconds")


def _normal_key(value: str) -> str:
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(value).strip())
    text = re.sub(r"[^0-9A-Za-z\u4e00-\u9fff]+", "_", text).strip("_").lower()
    return text or "field"


def _is_missing(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, str) and value.strip().casefold() in _MISSING_VALUES:
        return True
    return False


def _optional_text(value: Any) -> str | None:
    if _is_missing(value):
        return None
    text = str(value).strip()
    return text or None


def _parse_timestamp(value: Any, row_number: int) -> tuple[datetime, bool]:
    if value is None or str(value).strip() == "":
        raise DatasetImportError(f"row {row_number}: timestamp is required")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        # Numeric values are epoch seconds by convention and carry an explicit UTC.
        seconds = float(value)
        if seconds > 10_000_000_000:
            seconds /= 1000.0
        return datetime.fromtimestamp(seconds, tz=timezone.utc), True
    text = str(value).strip()
    if re.fullmatch(r"-?\d+(?:\.\d+)?", text):
        return _parse_timestamp(float(text), row_number)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as error:
        raise DatasetImportError(
            f"row {row_number}: timestamp must be ISO 8601 (or epoch seconds); got {text!r}"
        ) from error
    return parsed, parsed.tzinfo is not None


def _strip_forbidden(
    value: Any, *, path: str = "", excluded: set[str] | list[str] | None = None
) -> Any:
    """Remove scoring fields recursively before anything becomes model-visible."""
    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            name = str(key).strip()
            normalized = _normal_key(name)
            child = f"{path}.{name}" if path else name
            if is_forbidden_field_name(name, FORBIDDEN_MODEL_FIELDS):
                if excluded is not None:
                    if isinstance(excluded, set):
                        excluded.add(child)
                    else:
                        excluded.append(child)
                continue
            cleaned[str(key)] = _strip_forbidden(item, path=child, excluded=excluded)
        return cleaned
    if isinstance(value, list):
        return [
            _strip_forbidden(item, path=f"{path}[{index}]", excluded=excluded)
            for index, item in enumerate(value)
        ]
    return value


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _record_from_mapping(
    original: Mapping[str, Any],
    *,
    row_number: int,
    excluded_fields: set[str],
    fixed_raw: str | None = None,
) -> ParsedLogRecord:
    if not isinstance(original, Mapping):
        raise DatasetImportError(f"row {row_number}: each record must be a JSON object")
    # Normalize keys while remembering the original spelling for provenance.
    aliases: dict[str, str] = {}
    for field, candidates in CORE_ALIASES.items():
        for candidate in candidates:
            for raw_key in original:
                if _normal_key(str(raw_key)) == _normal_key(candidate):
                    aliases[field] = str(raw_key)
                    break
            if field in aliases:
                break

    def core(name: str) -> Any:
        raw_key = aliases.get(name)
        return original.get(raw_key) if raw_key is not None else None

    timestamp_value = core("timestamp")
    event_dt, aware = _parse_timestamp(timestamp_value, row_number)
    source_event_id = _optional_text(core("event_id"))
    host = _optional_text(core("host"))
    user = _optional_text(core("user"))
    ip = _optional_text(core("ip"))
    source = _optional_text(core("source")) or "imported-log"
    message = _optional_text(core("message")) or ""
    event_code = _optional_text(core("event_code"))
    if not message:
        # A log without a message is still valid if it has a raw payload.
        message = "导入日志事件（原始记录见 raw）"

    metadata_keys = {
        *SOURCE_MANIFEST_FIELDS,
        *FORBIDDEN_MODEL_FIELDS,
        "timestamp",
        "event_id",
        "host",
        "user",
        "ip",
        "source",
        "message",
        "event_code",
    }
    details: dict[str, Any] = {}
    raw_details = original.get("details")
    if isinstance(raw_details, str) and raw_details.strip():
        try:
            raw_details = json.loads(raw_details)
        except json.JSONDecodeError as error:
            raise DatasetImportError(
                f"row {row_number}: details_json must contain a JSON object"
            ) from error
    if isinstance(raw_details, Mapping):
        cleaned = _strip_forbidden(raw_details, excluded=excluded_fields)
        details.update({_normal_key(k): v for k, v in cleaned.items()})
    elif raw_details is not None:
        raise DatasetImportError(f"row {row_number}: details must be a JSON object")
    raw_details_json = original.get("details_json")
    if raw_details_json is not None and not raw_details:
        try:
            parsed_details = json.loads(str(raw_details_json))
        except json.JSONDecodeError as error:
            raise DatasetImportError(
                f"row {row_number}: details_json must contain a JSON object"
            ) from error
        if not isinstance(parsed_details, Mapping):
            raise DatasetImportError(f"row {row_number}: details_json must be an object")
        cleaned = _strip_forbidden(parsed_details, excluded=excluded_fields)
        details.update({_normal_key(k): v for k, v in cleaned.items()})

    for key, value in original.items():
        name = str(key).strip()
        normalized = _normal_key(name)
        if (
            name in metadata_keys
            or normalized in metadata_keys
            or is_forbidden_field_name(name, FORBIDDEN_MODEL_FIELDS)
            or value is None
            or isinstance(value, (dict, list))
        ):
            continue
        details.setdefault(normalized, _strip_forbidden(value, excluded=excluded_fields))
    if event_code is not None:
        details.setdefault("event_code", event_code)
    details["original_timestamp"] = timestamp_value
    details["timestamp_timezone"] = "explicit" if aware else "unknown"

    # Raw evidence retains the observable event row without scoring columns.
    if fixed_raw is not None:
        raw = fixed_raw
    elif original.get("raw") is not None:
        raw = str(original["raw"])
    else:
        raw = json.dumps(
            {
                "event_id": source_event_id,
                "timestamp": timestamp_value,
                "host": host,
                "user": user,
                "ip": ip,
                "source": source,
                "message": message,
                "details": details,
            },
            ensure_ascii=False,
            sort_keys=True,
        )

    fingerprint = _canonical(
        {
            "source_event_id": source_event_id,
            "timestamp": event_dt.isoformat(),
            "timestamp_aware": aware,
            "host": host,
            "user": user,
            "ip": ip,
            "source": source,
            "message": message,
            "details": details,
            "raw": raw,
        }
    )
    return ParsedLogRecord(
        row_number=row_number,
        original_timestamp=timestamp_value,
        event_dt=event_dt,
        timestamp_aware=aware,
        source_event_id=source_event_id,
        host=host,
        user=user,
        ip=ip,
        source=source,
        message=message,
        details=details,
        raw=raw,
        fingerprint=fingerprint,
    )


def _records_from_json(payload: Any) -> list[Mapping[str, Any]]:
    if isinstance(payload, list):
        records = payload
    elif isinstance(payload, Mapping):
        nested = next(
            (payload.get(key) for key in ("records", "events", "logs") if isinstance(payload.get(key), list)),
            None,
        )
        if nested is not None:
            records = nested
        elif "alert" in payload and "events" in payload:
            raise DatasetImportError(
                "Input looks like an already-built case; this command imports raw log rows only."
            )
        else:
            records = [payload]
    else:
        raise DatasetImportError("JSON input must be a list of records or an object with records/events/logs")
    for index, item in enumerate(records, start=1):
        if not isinstance(item, Mapping):
            raise DatasetImportError(f"row {index}: each JSON record must be an object")
    return list(records)


def _parse_rows(
    input_path: Path,
    input_format: str,
) -> tuple[list[Mapping[str, Any] | tuple[Mapping[str, Any], str]], str]:
    suffix = input_path.suffix.casefold()
    fmt = input_format.casefold()
    if fmt == "auto":
        fmt = {
            ".json": "json",
            ".jsonl": "jsonl",
            ".ndjson": "jsonl",
            ".csv": "csv",
            ".log": "windows-text",
            ".txt": "windows-text",
        }.get(suffix, "")
        if not fmt:
            raise DatasetImportError(
                "Cannot infer --input-format from suffix; use json, jsonl, csv or windows-text"
            )
    text = input_path.read_text(encoding="utf-8-sig")
    if fmt == "json":
        return _records_from_json(json.loads(text)), fmt
    if fmt == "jsonl":
        rows: list[Mapping[str, Any]] = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as error:
                raise DatasetImportError(f"JSONL line {line_number}: {error}") from error
            if not isinstance(item, Mapping):
                raise DatasetImportError(f"JSONL line {line_number}: each line must be an object")
            rows.append(item)
        return rows, fmt
    if fmt == "csv":
        reader = csv.DictReader(text.splitlines())
        if not reader.fieldnames:
            raise DatasetImportError("CSV input needs a header row")
        return [dict(row) for row in reader], fmt
    if fmt == "windows-text":
        windows_rows = parse_windows_text(text)
        return [
            (
                {
                    "timestamp": record.timestamp,
                    "source_event_id": record.fields.get("RecordNumber")
                    or _sha256_text(record.raw)[:16],
                    "host": record.fields.get("ComputerName"),
                    "user": record.fields.get("User"),
                    "source": f"Windows/{record.fields.get('LogName', 'unknown')}",
                    "event_code": record.fields.get("EventCode"),
                    "message": record.message,
                    "details": {
                        "original_fields": record.fields,
                        "timestamp_timezone": "unknown",
                    },
                },
                record.raw,
            )
            for record in windows_rows
        ], fmt
    raise DatasetImportError(f"Unsupported input format: {input_format!r}")


def parse_log_file(
    input_path: Path,
    *,
    input_format: str = "auto",
    excluded_fields: set[str] | None = None,
) -> tuple[list[ParsedLogRecord], str]:
    rows, resolved_format = _parse_rows(input_path, input_format)
    excluded = excluded_fields if excluded_fields is not None else set()
    records: list[ParsedLogRecord] = []
    for row_number, row in enumerate(rows, start=1):
        if isinstance(row, tuple):
            mapping, fixed_raw = row
        else:
            mapping, fixed_raw = row, None
        records.append(
            _record_from_mapping(
                mapping,
                row_number=row_number,
                excluded_fields=excluded,
                fixed_raw=fixed_raw,
            )
        )
    return records, resolved_format


def deduplicate_records(
    records: Iterable[ParsedLogRecord],
) -> tuple[list[ParsedLogRecord], int]:
    """Deduplicate identical event ids/rows and reject conflicting contents."""
    seen_ids: dict[str, ParsedLogRecord] = {}
    seen_derived: dict[str, ParsedLogRecord] = {}
    unique: list[ParsedLogRecord] = []
    duplicates = 0
    for record in records:
        if record.source_event_id:
            previous = seen_ids.get(record.source_event_id)
            if previous is not None:
                if previous.fingerprint != record.fingerprint:
                    raise ImportConflictError(
                        f"source_event_id {record.source_event_id!r} has conflicting content "
                        f"at rows {previous.row_number} and {record.row_number}"
                    )
                duplicates += 1
                continue
            seen_ids[record.source_event_id] = record
        else:
            derived = _sha256_text(record.fingerprint)
            previous = seen_derived.get(derived)
            if previous is not None:
                duplicates += 1
                continue
            seen_derived[derived] = record
        unique.append(record)
    return unique, duplicates


def _subject_value(record: ParsedLogRecord, subject: str) -> str | None:
    if subject == "host":
        return record.host
    if subject == "user":
        return record.user
    return record.host or record.user


def select_correlated_records(
    records: list[ParsedLogRecord],
    *,
    contains: str | None = None,
    seed_event_id: str | None = None,
    subject: str = "auto",
    window_minutes: int = 30,
    max_events: int = 50,
) -> tuple[list[ParsedLogRecord], ParsedLogRecord, str, str]:
    if window_minutes < 0 or max_events < 1:
        raise DatasetImportError("window-minutes must be >= 0 and max-events must be >= 1")
    if subject not in {"auto", "host", "user"}:
        raise DatasetImportError("subject must be auto, host or user")
    if seed_event_id:
        seed = next(
            (record for record in records if record.source_event_id == seed_event_id), None
        )
        if seed is None:
            raise DatasetImportError(f"seed event id not found: {seed_event_id}")
    else:
        candidates = [
            record
            for record in records
            if not contains or contains.casefold() in f"{record.message}\n{record.raw}".casefold()
        ]
        if not candidates:
            raise DatasetImportError("No records match --contains; nothing to import.")
        seed = candidates[0]
    chosen_subject = subject
    subject_value = _subject_value(seed, chosen_subject)
    if not subject_value:
        raise DatasetImportError(
            f"Seed event row {seed.row_number} has no subject for --subject {subject}"
        )
    if chosen_subject == "auto":
        chosen_subject = "host" if seed.host else "user"

    same_subject = [
        record
        for record in records
        if _subject_value(record, chosen_subject) == subject_value
    ]
    mismatched_awareness = [
        record
        for record in same_subject
        if record.timestamp_aware != seed.timestamp_aware
    ]
    if mismatched_awareness:
        raise DatasetImportError(
            "Cannot correlate timezone-naive and timezone-aware timestamps; "
            "provide an explicit offset for all records of this subject."
        )
    window_seconds = window_minutes * 60
    selected = [
        record
        for record in same_subject
        if abs((record.event_dt - seed.event_dt).total_seconds()) <= window_seconds
    ]
    selected.sort(key=lambda record: (record.event_dt, record.row_number))
    if len(selected) > max_events:
        raise DatasetImportError(
            f"Correlated selection has {len(selected)} events, above max-events={max_events}; "
            "narrow the window or choose a different seed."
        )
    return selected, seed, chosen_subject, subject_value


def _event_id(record: ParsedLogRecord) -> str:
    return "EV-EXT-" + _sha256_text(record.fingerprint)[:16]


def prepare_dataset_case(
    input_path: Path,
    *,
    alert_id: str,
    source_dataset: str,
    source_url: str = "",
    input_format: str = "auto",
    contains: str | None = None,
    seed_event_id: str | None = None,
    subject: str = "auto",
    window_minutes: int = 30,
    max_events: int = 50,
    kind: str = "endpoint",
    severity: str = "medium",
    title: str = "导入日志待调查",
    source_file: str | None = None,
    expected_sha256: str | None = None,
) -> tuple[CaseRecord, dict[str, Any]]:
    """Convert one static input file into a generic, unlabelled case."""
    if not input_path.is_file():
        raise DatasetImportError(f"Input file not found: {input_path}")
    if not alert_id.strip():
        raise DatasetImportError("alert_id is required")
    if kind not in {"endpoint", "identity", "data"}:
        raise DatasetImportError("kind must be endpoint, identity or data")
    if severity not in {"low", "medium", "high", "critical"}:
        raise DatasetImportError("severity must be low, medium, high or critical")
    payload = input_path.read_bytes()
    digest = hashlib.sha256(payload).hexdigest()
    if expected_sha256 and digest != expected_sha256.lower():
        raise DatasetImportError("Source SHA256 mismatch; verify the downloaded file.")
    excluded_fields: set[str] = set()
    parsed, resolved_format = parse_log_file(
        input_path, input_format=input_format, excluded_fields=excluded_fields
    )
    if not parsed:
        raise DatasetImportError("Input has no log rows")
    unique, duplicates = deduplicate_records(parsed)
    selected, seed, chosen_subject, subject_value = select_correlated_records(
        unique,
        contains=contains,
        seed_event_id=seed_event_id,
        subject=subject,
        window_minutes=window_minutes,
        max_events=max_events,
    )
    events: list[SecurityEvent] = []
    provenance_events: list[dict[str, Any]] = []
    for record in selected:
        event_id = _event_id(record)
        events.append(
            SecurityEvent(
                id=event_id,
                timestamp=record.timestamp,
                source=record.source,
                message=record.message,
                details=record.details,
                raw=record.raw,
            )
        )
        provenance_events.append(
            {
                "case_event_id": event_id,
                "source_event_id": record.source_event_id,
                "source_row_number": record.row_number,
                "original_timestamp": record.original_timestamp,
                "normalized_timestamp": record.timestamp,
                "timestamp_timezone": "explicit" if record.timestamp_aware else "unknown",
                "raw_row_sha256": _sha256_text(record.raw),
            }
        )
    imported_at = datetime.now(timezone.utc).isoformat()
    case = CaseRecord(
        alert=Alert(
            id=alert_id,
            title=title,
            description=(
                f"从导入日志中按主体与时间窗口整理了 {len(events)} 条事件。"
                "请依据原始记录调查行为性质，并说明证据缺口。"
            ),
            severity=severity,  # type: ignore[arg-type]
            source="Imported log",
            kind=kind,  # type: ignore[arg-type]
            rule="Imported structured log events",
            business_context=(
                "来源元数据与本次导入分开保存。业务用途、批准、签名、威胁情报及"
                "未提供的上下文保持未知，不因导入而推定正常或恶意。"
            ),
            tags=["external-import"],
            entity=AlertEntity(
                user=seed.user or "unknown",
                host=seed.host or "unknown",
                ip=seed.ip or "unknown",
            ),
        ),
        events=events,
    )
    provenance: dict[str, Any] = {
        "schema_version": "tracepilot-import-provenance/1.0",
        "source_dataset": source_dataset,
        "source_file": source_file or input_path.name,
        "source_url": source_url,
        "source_sha256": digest,
        "parser_version": PARSER_VERSION,
        "imported_at": imported_at,
        "input_format": resolved_format,
        "label_source": "unreviewed",
        "review_status": "pending",
        "conversion": {
            "core_aliases": {
                name: [candidate for candidate in candidates]
                for name, candidates in CORE_ALIASES.items()
            },
            "forbidden_fields_dropped": sorted(excluded_fields),
            "details_policy": (
                "Keys are normalized to snake_case. Forbidden scoring keys are removed "
                "recursively; details_json is parsed as an object. Missing values remain unknown."
            ),
        },
        "correlation": {
            "subject_field": chosen_subject,
            "subject_value": subject_value,
            "seed_event_id": seed.source_event_id,
            "seed_row_number": seed.row_number,
            "seed_timestamp": seed.timestamp,
            "window_minutes": window_minutes,
            "window_endpoints_inclusive": True,
            "max_events": max_events,
        },
        "counts": {
            "raw_log_rows": len(parsed),
            "valid_events": len(parsed),
            "unique_events": len(unique),
            "duplicates_removed": duplicates,
            "selected_events": len(events),
            "cases": 1,
            "independent_event_chains": 1,
        },
        "inherited_context": {
            "asset": "unknown",
            "user_context": "unknown",
            "intel": "unknown",
            "approval": "unknown",
            "timezone": "per event; unknown when input has no offset",
        },
        "event_provenance": provenance_events,
    }
    return case, provenance


def _configure_stdio() -> None:
    import sys

    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    _configure_stdio()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--alert-id", required=True)
    parser.add_argument("--source-dataset", required=True)
    parser.add_argument("--source-url", default="")
    parser.add_argument("--source-file")
    parser.add_argument("--input-format", choices=["auto", "json", "jsonl", "csv", "windows-text"], default="auto")
    parser.add_argument("--contains")
    parser.add_argument("--seed-event-id")
    parser.add_argument("--subject", choices=["auto", "host", "user"], default="auto")
    parser.add_argument("--window-minutes", type=int, default=30)
    parser.add_argument("--max-events", type=int, default=50)
    parser.add_argument("--kind", choices=["endpoint", "identity", "data"], default="endpoint")
    parser.add_argument("--severity", choices=["low", "medium", "high", "critical"], default="medium")
    parser.add_argument("--title", default="导入日志待调查")
    parser.add_argument("--expected-sha256")
    args = parser.parse_args(argv)
    provenance_path = args.output.with_suffix(".provenance.json")
    if args.output.exists() or provenance_path.exists():
        parser.error("Output already exists; choose a new --output path.")
    try:
        case, provenance = prepare_dataset_case(
            args.input,
            alert_id=args.alert_id,
            source_dataset=args.source_dataset,
            source_url=args.source_url,
            input_format=args.input_format,
            contains=args.contains,
            seed_event_id=args.seed_event_id,
            subject=args.subject,
            window_minutes=args.window_minutes,
            max_events=args.max_events,
            kind=args.kind,
            severity=args.severity,
            title=args.title,
            source_file=args.source_file,
            expected_sha256=args.expected_sha256,
        )
    except (OSError, UnicodeError, ValueError) as error:
        parser.error(str(error))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(case.model_dump(mode="json", exclude_none=True), ensure_ascii=False, indent=2)
        + "\n",
        encoding="utf-8",
    )
    provenance_path.write_text(
        json.dumps(provenance, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    counts = provenance["counts"]
    print(
        "Imported {selected} of {raw} raw rows ({unique} unique valid events; "
        "{dups} duplicates removed) into 1 case / 1 event chain.".format(
            selected=counts["selected_events"],
            raw=counts["raw_log_rows"],
            unique=counts["unique_events"],
            dups=counts["duplicates_removed"],
        )
    )
    print(f"Alert ID: {case.alert.id}")
    print(f"Case JSON: {args.output.resolve()}")
    print(f"Provenance: {provenance_path.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
