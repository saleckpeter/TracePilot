"""Structured-fact checks shared by the rule baseline and offline model.

Only structured observations may support a benign decision. Explicit adverse
key/value observations in log text may veto one, never authorize one.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Iterable, Literal, Mapping, Sequence

APPROVED_BENIGN_SIGNALS = frozenset(
    {"approved_automation", "signed_process", "trusted_destination"}
)
IDENTITY_BENIGN_SIGNALS = frozenset({"corporate_vpn", "mfa_success"})

FactStatus = Literal["not_applicable", "supported", "conflicted", "incomplete"]

_TRUE_WORDS = {"true", "yes", "1", "on", "enabled", "present"}
_FALSE_WORDS = {"false", "no", "0", "off", "disabled", "absent"}
_MISSING_DEVICE_VALUES = {"", "unknown", "none", "null", "n/a", "na", "未知", "—"}

_DEVICE_NEGATIVE_TRUE_KEYS = (
    "device_changed",
    "new_device",
    "unfamiliar_device",
    "is_new_device",
)
_DEVICE_FALSE_KEYS = (
    "device_consistent",
    "device_trusted",
    "device_known",
    "device_registered",
    "is_known_device",
    "known_device",
)
_DEVICE_ID_KEYS = ("device_id", "device_fingerprint", "device_ref", "device_identifier")
_MFA_FALSE_KEYS = ("mfa_success", "mfa_ok", "mfa_succeeded", "mfa")
_VPN_FALSE_KEYS = (
    "corporate_vpn",
    "managed_vpn",
    "vpn_managed",
    "is_corporate_vpn",
    "vpn_trusted",
)
_SIGNED_FALSE_KEYS = ("signed", "process_signed", "is_signed", "signature_valid")
_APPROVAL_FALSE_KEYS = (
    "approved",
    "task_approved",
    "approval_valid",
    "approved_for_current_task",
    "approval_scope_matches",
    "approval_covers_task",
)
_TRUST_FALSE_KEYS = (
    "trusted_destination",
    "destination_trusted",
    "target_trusted",
    "destination_allowlisted",
    "is_trusted_destination",
)
_SENSITIVE_BOOL_KEYS = (
    "sensitive_content",
    "dlp_match",
    "dlp_sensitive",
    "sensitive_detected",
    "contains_sensitive_data",
    "matched_sensitive_content",
)
_SENSITIVE_LIST_KEYS = ("dlp_matches", "sensitive_findings", "sensitive_labels")
_DLP_SAFE_STATUS = {
    "clean",
    "no_match",
    "no match",
    "pass",
    "passed",
    "normal",
    "none",
    "not_matched",
    "not matched",
    "无命中",
    "未命中",
}
_DLP_RISK_STATUS = {
    "hit",
    "matched",
    "sensitive",
    "block",
    "blocked",
    "detected",
    "risk",
    "命中",
    "敏感",
}
_RISKY_ACCESS = {
    "abnormal",
    "unexpected",
    "sensitive",
    "restricted",
    "elevated",
    "unusual",
    "denied",
    "high_risk",
    "high-risk",
    "异常",
    "越权",
}


@dataclass(frozen=True)
class FactFinding:
    code: str
    message: str
    evidence_ids: tuple[str, ...] = ()
    field: str | None = None


@dataclass(frozen=True)
class FactAudit:
    status: FactStatus = "not_applicable"
    conflicts: tuple[FactFinding, ...] = ()
    gaps: tuple[FactFinding, ...] = ()
    supports: tuple[FactFinding, ...] = ()

    @property
    def blocks_benign(self) -> bool:
        return bool(self.conflicts or self.gaps)

    @property
    def benign_allowed(self) -> bool:
        return self.status in {"supported", "not_applicable"}

    @property
    def conflict_evidence_ids(self) -> list[str]:
        seen: list[str] = []
        for finding in (*self.conflicts, *self.gaps):
            for item in finding.evidence_ids:
                if item not in seen:
                    seen.append(item)
        return seen

    @property
    def issue_codes(self) -> list[str]:
        return list(
            dict.fromkeys(
                finding.code for finding in (*self.conflicts, *self.gaps)
            )
        )

    def summary(self) -> str:
        findings = (*self.conflicts, *self.gaps)
        return " ".join(finding.message for finding in findings)


def _bool_value(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in _TRUE_WORDS:
            return True
        if normalized in _FALSE_WORDS:
            return False
    return None


def _event_id(event: Mapping[str, Any]) -> str:
    return str(event.get("id") or "<unknown-event>")


def _details(event: Mapping[str, Any]) -> Mapping[str, Any]:
    details = event.get("details")
    return details if isinstance(details, Mapping) else {}


def _normal_device(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if text.casefold() in _MISSING_DEVICE_VALUES:
        return None
    return text


def _device_values(event: Mapping[str, Any]) -> list[tuple[str, str]]:
    details = _details(event)
    values: list[tuple[str, str]] = []
    for key in _DEVICE_ID_KEYS:
        if key not in details:
            continue
        normalized = _normal_device(details.get(key))
        if normalized is not None:
            values.append((key, normalized))
    return values


def _finding_for_flag(
    events: Sequence[Mapping[str, Any]],
    *,
    keys: Iterable[str],
    want: bool,
    code: str,
    label: str,
) -> list[FactFinding]:
    findings: list[FactFinding] = []
    for event in events:
        details = _details(event)
        for key in keys:
            if key not in details:
                continue
            value = _bool_value(details.get(key))
            if value is want:
                findings.append(
                    FactFinding(
                        code=code,
                        field=key,
                        evidence_ids=(_event_id(event),),
                        message=(
                            f"事件 {_event_id(event)} 的结构化字段 {key}={str(value).lower()}，"
                            f"与{label}前提冲突。"
                        ),
                    )
                )
    return findings


def _audit_identity(events: Sequence[Mapping[str, Any]]) -> tuple[list[FactFinding], list[FactFinding], list[FactFinding]]:
    conflicts: list[FactFinding] = []
    gaps: list[FactFinding] = []
    supports: list[FactFinding] = []
    identity_events = [
        event
        for event in events
        if _device_values(event)
        or any(key in _details(event) for key in (*_MFA_FALSE_KEYS, *_VPN_FALSE_KEYS, *_DEVICE_FALSE_KEYS, *_DEVICE_NEGATIVE_TRUE_KEYS))
        or any(
            signal in _details(event).get("signals", [])
            for signal in IDENTITY_BENIGN_SIGNALS
        )
    ]
    scope = identity_events or list(events)

    conflicts.extend(
        _finding_for_flag(
            scope,
            keys=_DEVICE_NEGATIVE_TRUE_KEYS,
            want=True,
            code="device_mismatch",
            label="设备一致且可信",
        )
    )
    conflicts.extend(
        _finding_for_flag(
            scope,
            keys=_DEVICE_FALSE_KEYS,
            want=False,
            code="device_mismatch",
            label="设备一致且可信",
        )
    )
    conflicts.extend(
        _finding_for_flag(
            scope,
            keys=_MFA_FALSE_KEYS,
            want=False,
            code="mfa_contradiction",
            label="MFA 成功",
        )
    )
    conflicts.extend(
        _finding_for_flag(
            scope,
            keys=_VPN_FALSE_KEYS,
            want=False,
            code="corporate_vpn_contradiction",
            label="受管企业 VPN",
        )
    )

    for event in scope:
        access = _details(event).get("resource_access")
        if isinstance(access, str) and access.strip().casefold() in _RISKY_ACCESS:
            conflicts.append(
                FactFinding(
                    code="resource_access_contradiction",
                    field="resource_access",
                    evidence_ids=(_event_id(event),),
                    message=(
                        f"事件 {_event_id(event)} 的资源访问为 {access!r}，"
                        "与正常访问前提冲突。"
                    ),
                )
            )

    device_observations: list[tuple[str, str, str]] = []
    for event in scope:
        for key, value in _device_values(event):
            device_observations.append((_event_id(event), key, value))
    distinct_devices = sorted({item[2] for item in device_observations})
    if len(distinct_devices) > 1:
        event_ids = tuple(dict.fromkeys(item[0] for item in device_observations))
        conflicts.append(
            FactFinding(
                code="device_mismatch",
                field="device_id",
                evidence_ids=event_ids,
                message=(
                    "多次登录的结构化设备标识不一致："
                    + "、".join(distinct_devices)
                    + f"（事件 {', '.join(event_ids)}）。"
                ),
            )
        )
    explicit_device_support = any(
        _bool_value(_details(event).get(key)) is True
        for event in scope
        for key in _DEVICE_FALSE_KEYS
        if key in _details(event) and key != "device_trusted"
    )
    distinct_events = len({item[0] for item in device_observations})
    if not conflicts:
        if explicit_device_support or (len(distinct_devices) == 1 and distinct_events >= 2):
            supports.append(
                FactFinding(
                    code="device_consistent",
                    evidence_ids=tuple(dict.fromkeys(item[0] for item in device_observations)),
                    message="两次登录观察到的结构化设备标识一致。",
                )
            )
        elif len(distinct_devices) == 1:
            gaps.append(
                FactFinding(
                    code="device_evidence_missing",
                    field="device_id",
                    evidence_ids=tuple(dict.fromkeys(item[0] for item in device_observations)),
                    message=(
                        "仅有一个可用设备指纹，缺少可比较的第二次观察，"
                        "无法确认设备一致；缺失字段不能当作明确正常。"
                    ),
                )
            )
        else:
            gaps.append(
                FactFinding(
                    code="device_evidence_missing",
                    field="device_id",
                    evidence_ids=tuple(_event_id(event) for event in scope),
                    message=(
                        "登录事件缺少可比较的设备指纹或设备一致性字段，"
                        "无法确认设备一致；缺失字段不能当作明确正常。"
                    ),
                )
            )
    return conflicts, gaps, supports


def _is_network_inventory(events: Sequence[Mapping[str, Any]], rule: str) -> bool:
    """Only exempt pure network discovery records from the DLP prerequisite."""
    activity = rule.casefold().replace("_", " ").replace("-", " ")
    if not any(activity.endswith(term) for term in (" scanning", " scan", "asset discovery", "network inventory")):
        return False
    transfer_keys = {
        "bytes", "bytes_out", "outbound_bytes", "bytes_sent", "upload_bytes",
        "dlp_status", *_SENSITIVE_BOOL_KEYS, *_SENSITIVE_LIST_KEYS,
    }
    return bool(events) and all(
        str(event.get("source", "")).upper() == "NDR"
        and not transfer_keys.intersection(_details(event))
        and "sensitive_data_transfer" not in (_details(event).get("signals") or [])
        for event in events
    )


# Never infer a verdict from free prose. Recognize only explicit log fields
# delimited like key=value or JSON, not substrings of filenames or URLs.
_LOG_RISK_FIELDS = {
    **dict.fromkeys(_SIGNED_FALSE_KEYS, ("signed_process_contradiction", False)),
    **dict.fromkeys(_APPROVAL_FALSE_KEYS, ("approved_automation_contradiction", False)),
    **dict.fromkeys(_TRUST_FALSE_KEYS, ("trusted_destination_contradiction", False)),
    **dict.fromkeys(_SENSITIVE_BOOL_KEYS, ("sensitive_content_detected", True)),
    "dlp_status": ("sensitive_content_detected", None),
}
_LOG_FIELD = re.compile(
    r"""(?:^|[\s,;|{])["']?(?P<key>""" + "|".join(_LOG_RISK_FIELDS)
    + r""")["']?\s*[:=]\s*["']?(?P<value>[\w-]+)["']?(?=$|[\s,;|}\]])""",
    re.IGNORECASE,
)


def _log_conflicts(events: Sequence[Mapping[str, Any]]) -> list[FactFinding]:
    findings = []
    for event in events:
        seen: set[str] = set()
        for source in ("raw", "message"):
            text = event.get(source)
            if not isinstance(text, str):
                continue
            for match in _LOG_FIELD.finditer(text):
                key = match["key"].casefold()
                value = match["value"].casefold()
                code, risk = _LOG_RISK_FIELDS[key]
                adverse = value in _DLP_RISK_STATUS if risk is None else _bool_value(value) is risk
                if not adverse or key in seen:
                    continue
                seen.add(key)
                findings.append(FactFinding(
                    code=code,
                    field=key,
                    evidence_ids=(_event_id(event),),
                    message=f"事件 {_event_id(event)} 的原始日志含 {key}={value}，请核实后再决定是否放行。",
                ))
    return findings


def _audit_data_transfer(
    events: Sequence[Mapping[str, Any]], alert_kind: str, rule: str
) -> tuple[list[FactFinding], list[FactFinding], list[FactFinding]]:
    conflicts: list[FactFinding] = []
    gaps: list[FactFinding] = []
    supports: list[FactFinding] = []
    scope = list(events)

    conflicts.extend(
        _finding_for_flag(
            scope,
            keys=_SIGNED_FALSE_KEYS,
            want=False,
            code="signed_process_contradiction",
            label="进程已签名",
        )
    )
    conflicts.extend(
        _finding_for_flag(
            scope,
            keys=_APPROVAL_FALSE_KEYS,
            want=False,
            code="approved_automation_contradiction",
            label="任务已批准",
        )
    )
    conflicts.extend(
        _finding_for_flag(
            scope,
            keys=_TRUST_FALSE_KEYS,
            want=False,
            code="trusted_destination_contradiction",
            label="目标可信",
        )
    )

    safe_dlp_seen = False
    for event in scope:
        details = _details(event)
        if "destination_reputation" in details:
            reputation = str(details["destination_reputation"]).strip().lower()
            if reputation in {"unknown", "malicious", "untrusted"}:
                findings = gaps if reputation == "unknown" else conflicts
                findings.append(FactFinding(
                    code="destination_trust_unverified",
                    field="destination_reputation",
                    evidence_ids=(_event_id(event),),
                    message=f"事件 {_event_id(event)} 的目标信誉为 {reputation}，尚不能确认目标可信。",
                ))
        for key in _SENSITIVE_BOOL_KEYS:
            if key not in details:
                continue
            value = _bool_value(details.get(key))
            if value is True:
                conflicts.append(
                    FactFinding(
                        code="sensitive_content_detected",
                        field=key,
                        evidence_ids=(_event_id(event),),
                        message=(
                            f"事件 {_event_id(event)} 的 DLP 结构化字段 {key}=true："
                            "命中敏感内容，即使存在批准、签名和可信目标信号也不能直接判 benign。"
                        ),
                    )
                )
            elif value is False:
                safe_dlp_seen = True
        for key in _SENSITIVE_LIST_KEYS:
            if key not in details:
                continue
            raw = details.get(key)
            if isinstance(raw, (list, tuple, set)) and raw:
                conflicts.append(
                    FactFinding(
                        code="sensitive_content_detected",
                        field=key,
                        evidence_ids=(_event_id(event),),
                        message=(
                            f"事件 {_event_id(event)} 的 {key} 非空：命中敏感内容，"
                            "不能直接放行。"
                        ),
                    )
                )
            elif isinstance(raw, (list, tuple, set)) and not raw:
                safe_dlp_seen = True
        if "dlp_status" in details:
            status = str(details.get("dlp_status") or "").strip().lower()
            if status in _DLP_RISK_STATUS:
                conflicts.append(
                    FactFinding(
                        code="sensitive_content_detected",
                        field="dlp_status",
                        evidence_ids=(_event_id(event),),
                        message=(
                            f"事件 {_event_id(event)} 的 dlp_status={status!r}："
                            "DLP 命中需阻断 benign 结论。"
                        ),
                    )
                )
            elif status in _DLP_SAFE_STATUS:
                safe_dlp_seen = True

    if alert_kind == "data" and not conflicts and not _is_network_inventory(scope, rule):
        if safe_dlp_seen:
            supports.append(
                FactFinding(
                    code="dlp_clean",
                    evidence_ids=tuple(_event_id(event) for event in scope),
                    message="DLP 结构化字段明确显示未命中敏感内容。",
                )
            )
        else:
            gaps.append(
                FactFinding(
                    code="sensitive_content_unknown",
                    field="sensitive_content",
                    evidence_ids=tuple(_event_id(event) for event in scope),
                    message=(
                        "数据传输事件缺少 DLP sensitive_content 的明确结果，"
                        "无法确认未发现敏感内容；缺失字段不能当作 false。"
                    ),
                )
            )
    return conflicts, gaps, supports


def audit_facts(
    *,
    alert_kind: str,
    signals: Sequence[str],
    events: Sequence[Mapping[str, Any] | Any],
    intel_ids: Sequence[str] = (),
    rule: str = "",
) -> FactAudit:
    """Audit a would-be benign verdict against structured event facts.

    Scope the audit by the observed facts and alert type. Imported events need
    not have the derived signals used by the original rule baseline.
    """
    normalized_events: list[Mapping[str, Any]] = []
    for event in events:
        if isinstance(event, Mapping):
            normalized_events.append(event)
        elif hasattr(event, "model_dump"):
            normalized_events.append(event.model_dump(mode="json"))

    signal_set = set(signals)
    identity_candidate = (
        alert_kind == "identity" or IDENTITY_BENIGN_SIGNALS.issubset(signal_set)
    )
    approved_candidate = (
        alert_kind == "data"
        or APPROVED_BENIGN_SIGNALS.issubset(signal_set)
        or any(
            key in _details(event)
            for event in normalized_events
            for key in (
                *_SIGNED_FALSE_KEYS, *_APPROVAL_FALSE_KEYS, *_TRUST_FALSE_KEYS,
                *_SENSITIVE_BOOL_KEYS, *_SENSITIVE_LIST_KEYS, "dlp_status", "destination_reputation",
            )
        )
    )
    malicious_signal = bool(signal_set & {"malicious_ioc", "malicious_hash"})
    log_conflicts = _log_conflicts(normalized_events)
    if not approved_candidate and not identity_candidate and not malicious_signal and not log_conflicts:
        return FactAudit()

    conflicts: list[FactFinding] = []
    gaps: list[FactFinding] = []
    supports: list[FactFinding] = []
    if malicious_signal:
        conflicts.append(FactFinding(
            code="malicious_indicator",
            field="reputation",
            evidence_ids=tuple(dict.fromkeys(intel_ids)),
            message="存在恶意情报或恶意哈希命中，需核对关联事件后复核，不能直接放行。",
        ))
    if identity_candidate:
        found_conflicts, found_gaps, found_supports = _audit_identity(normalized_events)
        conflicts.extend(found_conflicts)
        gaps.extend(found_gaps)
        supports.extend(found_supports)
    if approved_candidate:
        found_conflicts, found_gaps, found_supports = _audit_data_transfer(
            normalized_events, alert_kind, rule
        )
        conflicts.extend(found_conflicts)
        gaps.extend(found_gaps)
        supports.extend(found_supports)

    # A source can report the same observation in details, raw and message.
    # Retain a conflicting raw observation even when details appear clean.
    observed = {(item.evidence_ids, item.field) for item in conflicts}
    conflicts.extend(item for item in log_conflicts if (item.evidence_ids, item.field) not in observed)
    if any(item.code == "sensitive_content_detected" for item in conflicts):
        supports = [item for item in supports if item.code != "dlp_clean"]
    status: FactStatus
    if conflicts:
        status = "conflicted"
    elif gaps:
        status = "incomplete"
    else:
        status = "supported"
    return FactAudit(
        status=status,
        conflicts=tuple(conflicts),
        gaps=tuple(gaps),
        supports=tuple(supports),
    )


def audit_case_facts(case: Any, signals: Sequence[str]) -> FactAudit:
    return audit_facts(
        alert_kind=str(case.alert.kind),
        rule=case.alert.rule,
        signals=signals,
        events=case.events,
        intel_ids=[f"TI-{item.value}" for item in case.intel if item.reputation == "malicious"],
    )
