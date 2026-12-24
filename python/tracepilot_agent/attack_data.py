"""Convert exported Windows text logs into an unlabelled importable case."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .schemas import Alert, AlertEntity, CaseRecord, SecurityEvent


EXAMPLE_URL = (
    "https://media.githubusercontent.com/media/splunk/attack_data/master/"
    "datasets/suspicious_behaviour/first_time_windows_service/windows-system.log"
)
HEADER = re.compile(
    r"(?m)^\d{2}/\d{2}/\d{4} \d{2}:\d{2}:\d{2} [AP]M\r?$"
    r"(?=\nLogName=)"
)
SERVICE_FIELDS = {
    "Service Name": "service_name",
    "Service File Name": "service_file_name",
    "Service Type": "service_type",
    "Service Start Type": "service_start_type",
    "Service Account": "service_account",
}


@dataclass(frozen=True)
class WindowsRecord:
    timestamp: str
    fields: dict[str, str]
    message: str
    raw: str


def parse_windows_text(text: str) -> list[WindowsRecord]:
    if text.lstrip().startswith("version https://git-lfs.github.com/spec/v1"):
        raise ValueError(
            "Input is a Git LFS pointer, not a log. Download the actual file "
            "from media.githubusercontent.com or use git lfs pull."
        )
    starts = [match.start() for match in HEADER.finditer(text)]
    if not starts:
        raise ValueError("Expected exported Windows text events with LogName= headers.")
    if text[: starts[0]].strip():
        raise ValueError("Unexpected content before the first event; check the format.")

    records = []
    for start, end in zip(starts, starts[1:] + [len(text)], strict=True):
        raw = text[start:end].strip("\r\n")
        lines = raw.splitlines()
        # This export has no timezone: preserve a naive timestamp, never add Z.
        timestamp = datetime.strptime(lines[0], "%m/%d/%Y %I:%M:%S %p").isoformat()
        fields = {}
        message = ""
        for index, line in enumerate(lines[1:], start=1):
            if line.startswith("Message="):
                message = "\n".join([line[len("Message=") :], *lines[index + 1 :]])
                break
            key, separator, value = line.partition("=")
            if separator:
                fields[key] = value
        if not all(fields.get(key) for key in ("LogName", "EventCode", "ComputerName")):
            raise ValueError(f"Incomplete event at {lines[0]}: missing required headers.")
        if not message:
            raise ValueError(f"Event at {lines[0]} has no message.")
        records.append(WindowsRecord(timestamp, fields, message, raw))
    return records


def prepare_case(
    input_path: Path,
    *,
    alert_id: str,
    contains: str,
    source_url: str,
    host: str | None = None,
    max_events: int = 50,
    expected_sha256: str | None = None,
) -> tuple[CaseRecord, dict]:
    if not contains.strip() or not alert_id.strip() or max_events < 1:
        raise ValueError("alert_id, contains and a positive max_events are required.")
    payload = input_path.read_bytes()
    digest = hashlib.sha256(payload).hexdigest()
    if expected_sha256 and digest != expected_sha256.lower():
        raise ValueError("Source SHA256 mismatch; verify the downloaded file.")
    records = parse_windows_text(payload.decode("utf-8-sig"))
    selected = [
        record
        for record in records
        if contains.casefold() in record.raw.casefold()
        and (host is None or record.fields["ComputerName"].casefold() == host.casefold())
    ]
    if not selected:
        raise ValueError("No matching events. Check --contains and --host.")
    hosts = {record.fields["ComputerName"] for record in selected}
    if len(hosts) != 1:
        raise ValueError("Matching events span multiple hosts; select one with --host.")
    if len(selected) > max_events:
        raise ValueError("Too many matching events; narrow the filter or raise --max-events.")

    events = []
    for record in selected:
        details = {
            "original_fields": record.fields,
            "timestamp_timezone": "unknown",
        }
        for line in record.message.splitlines():
            key, separator, value = line.partition(":")
            if separator and key.strip() in SERVICE_FIELDS:
                details[SERVICE_FIELDS[key.strip()]] = value.strip()
        events.append(
            SecurityEvent(
                id="EV-EXT-" + hashlib.sha256(record.raw.encode("utf-8")).hexdigest()[:16],
                timestamp=record.timestamp,
                source=f"Windows/{record.fields['LogName']}",
                message=record.message,
                details=details,
                raw=record.raw,
            )
        )

    case = CaseRecord(
        alert=Alert(
            id=alert_id,
            title="Windows 服务变更待调查",
            description=(
                f"从公开 Windows 日志中选取了包含 {contains!r} 的 {len(events)} 条事件。"
                "请根据原始记录调查行为性质，并说明证据缺口。"
            ),
            severity="medium",
            source="Windows System / Splunk Attack Data",
            kind="endpoint",
            rule="Imported Windows service events",
            business_context=(
                "这是从公开实验日志整理的人工调查入口。"
                "业务用途、变更批准、文件签名及威胁情报均未提供；时间未标注时区。"
            ),
            tags=["public-dataset", "windows-service", "external-import"],
            entity=AlertEntity(user="unknown", host=next(iter(hosts)), ip="unknown"),
        ),
        events=events,
    )
    provenance = {
        "dataset": "Splunk Attack Data / first_time_windows_service",
        "source_url": source_url,
        "scenario_url": "https://research.splunk.com/attack_data/cc9b2672-efc9-11eb-926b-550bf0943fbb/",
        "license_url": "https://github.com/splunk/attack_data/blob/master/LICENSE",
        "input_file": input_path.name,
        "source_sha256": digest,
        "parsed_events": len(records),
        "imported_events": len(events),
        "filter": {"contains": contains, "host": host},
        "alert_origin": "manually assembled investigation trigger over public lab logs",
        "timestamp_timezone": "unknown",
        "ground_truth": "unlabelled; dataset origin does not establish maliciousness",
        "event_ids": [event.id for event in events],
    }
    return case, provenance


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--alert-id", default="ALT-EXT-SPLUNK-001")
    parser.add_argument("--contains", default="Example Service")
    parser.add_argument("--source-url", default=EXAMPLE_URL)
    parser.add_argument("--host")
    parser.add_argument("--max-events", type=int, default=50)
    parser.add_argument("--expected-sha256")
    args = parser.parse_args()
    provenance_path = args.output.with_suffix(".provenance.json")
    if args.output.exists() or provenance_path.exists():
        parser.error("Output already exists; choose a new --output path.")
    try:
        case, provenance = prepare_case(
            args.input,
            alert_id=args.alert_id,
            contains=args.contains,
            source_url=args.source_url,
            host=args.host,
            max_events=args.max_events,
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
    print(f"Parsed: {provenance['parsed_events']}; imported: {len(case.events)}")
    print(f"Alert ID: {case.alert.id}")
    print(f"Case JSON: {args.output.resolve()}")
    print(f"Provenance: {provenance_path.resolve()}")
    return 0
