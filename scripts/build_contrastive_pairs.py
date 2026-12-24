"""Generate and validate the fixed-seed contrastive dataset (offline only)."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

from tracepilot_agent.contrastive import (  # noqa: E402
    CONTRASTIVE_DIR,
    validate_contrastive_dataset,
)

DATASET_VERSION = 2
DATASET_ID = f"tracepilot-contrastive-v{DATASET_VERSION}"
SEED = 20261223


class IdFactory:
    def __init__(self, seed: int):
        self.rng = random.Random(seed)

    def alert(self) -> str:
        return "TP-" + f"{self.rng.getrandbits(52):013x}"

    def event(self) -> str:
        return "EV-" + f"{self.rng.getrandbits(52):013x}"


def _event(timestamp: str, source: str, message: str, details: dict, raw: str) -> dict:
    return {
        "id": "__EVENT_ID__",
        "timestamp": timestamp,
        "source": source,
        "message": message,
        "details": details,
        "raw": raw,
    }


def _pair(
    ids: IdFactory,
    *,
    pair_id: str,
    domain: str,
    title: str,
    description: str,
    severity: str,
    source: str,
    rule: str,
    business_context: str,
    entity: dict,
    asset: dict,
    user_context: dict,
    intel: list[dict],
    events: list[dict],
    changed_event_index: int,
    changed_detail_fields: dict,
    changed_message: str,
    changed_raw: str,
    expected_base: str,
    expected_changed: str,
    expected_change: bool,
    label_reason: str,
    playbook_refs: list[str],
    key_event_indices: list[int],
    key_intel_values_base: list[str] | None = None,
    key_intel_values_changed: list[str] | None = None,
    changed_intel: list[dict] | None = None,
    changed_fact_summary: str = "",
) -> dict:
    # v2 varies just one observed field. A reputation can be mirrored by the
    # intel tool, but its target, confidence and other metadata must stay fixed.
    if len(changed_detail_fields) != 1:
        raise ValueError(f"{pair_id}: vary exactly one telemetry field")
    if changed_intel is not None:
        before = events[changed_event_index]["details"]
        if (
            len(intel) != 1
            or intel[0]["value"] != before["destination_host"]
            or intel[0]["reputation"] != before["destination_reputation"]
            or changed_intel != [
                {**intel[0], "reputation": changed_detail_fields["destination_reputation"]}
            ]
        ):
            raise ValueError(f"{pair_id}: intel must mirror only the destination reputation")
    alert_base = {
        "id": ids.alert(),
        "title": title,
        "description": description,
        "severity": severity,
        "source": source,
        "kind": domain,
        "rule": rule,
        "business_context": business_context,
        "tags": [domain],
        "entity": entity,
    }
    alert_changed = {**alert_base, "id": ids.alert()}
    base_events = []
    for event in events:
        base_events.append({**copy.deepcopy(event), "id": ids.event()})
    changed_events = copy.deepcopy(base_events)
    for event in changed_events:
        event["id"] = ids.event()
    changed_events[changed_event_index]["message"] = changed_message
    changed_events[changed_event_index]["raw"] = changed_raw
    changed_events[changed_event_index]["details"].update(changed_detail_fields)

    base_case = {
        "alert": alert_base,
        "events": base_events,
        "asset": copy.deepcopy(asset),
        "user_context": copy.deepcopy(user_context),
        "intel": copy.deepcopy(intel),
        "related_alerts": [],
    }
    changed_case = {
        "alert": alert_changed,
        "events": changed_events,
        "asset": copy.deepcopy(asset),
        "user_context": copy.deepcopy(user_context),
        "intel": copy.deepcopy(changed_intel if changed_intel is not None else intel),
        "related_alerts": [],
    }
    base_ids = [base_events[index]["id"] for index in key_event_indices]
    changed_ids = [changed_events[index]["id"] for index in key_event_indices]
    base_ids.extend(f"TI-{value}" for value in (key_intel_values_base or []))
    changed_ids.extend(f"TI-{value}" for value in (key_intel_values_changed or []))
    return {
        "base": base_case,
        "changed": changed_case,
        "label": {
            "pair_id": pair_id,
            "domain": domain,
            "alert_ids": {
                "base": alert_base["id"],
                "changed": alert_changed["id"],
            },
            "expected_change": expected_change,
            "change_kind": "causal" if expected_change else "irrelevant",
            "expected_verdicts": {"base": expected_base, "changed": expected_changed},
            "label_reason": label_reason,
            "key_evidence_ids": {"base": base_ids, "changed": changed_ids},
            "playbook_refs": playbook_refs,
            "review_status": "draft_unreviewed",
            "changed_fact": changed_fact_summary,
            "allowed_changes": {
                "event_index": changed_event_index,
                "detail_fields": sorted(changed_detail_fields),
                "context_fields": ["intel"] if changed_intel is not None else [],
            },
        },
    }


def build_records() -> tuple[list[dict], list[dict]]:
    ids = IdFactory(SEED)
    pair_specs: list[dict] = []

    # ---------------- identity ----------------
    identity_asset = {
        "hostname": "idp-sso",
        "owner": "Identity Platform",
        "criticality": "medium",
        "sensitive_data": [],
        "signals": [],
    }
    identity_user = {
        "display_name": "示例用户",
        "department": "Operations",
        "privileged": False,
        "mfa_enabled": True,
    }
    i1_events = [
        _event(
            "2026-11-15T01:00:00Z",
            "Identity",
            "账号通过公司新加坡 VPN 完成 MFA 登录，设备指纹登记为 7f3a9c21，资源访问正常。",
            {
                "auth_result": "success",
                "managed_vpn": True,
                "mfa_success": True,
                "device_id": "7f3a9c21",
                "device_known": True,
                "resource_access": "normal",
                "geo": "SG",
            },
            "auth=success vpn=managed mfa=ok device=7f3a9c21 device_known=true access=normal geo=SG",
        ),
        _event(
            "2026-11-15T01:29:00Z",
            "Identity",
            "账号通过公司上海 VPN 完成 MFA 登录，已登记设备的指纹为 7f3a9c21，资源访问正常。",
            {
                "auth_result": "success",
                "managed_vpn": True,
                "mfa_success": True,
                "device_id": "7f3a9c21",
                "device_known": True,
                "resource_access": "normal",
                "geo": "CN",
            },
            "auth=success vpn=managed mfa=ok device=7f3a9c21 device_known=true access=normal geo=CN",
        ),
    ]
    pair_specs.append(
        _pair(
            ids,
            pair_id="I1-device-consistency",
            domain="identity",
            title="同一账号短时间内跨地区登录",
            description="账号在 30 分钟内从两个地区完成认证，请结合 VPN、MFA 与设备上下文判断。",
            severity="medium",
            source="Identity",
            rule="Impossible Travel",
            business_context="受管企业账号；登录来源与设备信息来自身份平台。",
            entity={"user": "pilot.user.17", "host": "idp-sso", "ip": "192.0.2.17"},
            asset={**identity_asset, "criticality": "medium"},
            user_context={**identity_user, "display_name": "示例用户"},
            intel=[],
            events=i1_events,
            changed_event_index=1,
            changed_detail_fields={"device_id": "9c4e71b0"},
            changed_message="账号通过公司上海 VPN 完成 MFA 登录，已登记设备的指纹为 9c4e71b0，资源访问正常。",
            changed_raw="auth=success vpn=managed mfa=ok device=9c4e71b0 device_known=true access=normal geo=CN",
            expected_base="benign",
            expected_changed="suspicious",
            expected_change=True,
            label_reason="受管 VPN、MFA 成功、设备一致且访问正常时可判地理位置误报。即使两台设备均已登记，跨地区登录的指纹不同仍需复核。",
            playbook_refs=["KB-IDENTITY-PLAYBOOK-01", "KB-TRIAGE-POLICY-03", "KB-TRIAGE-POLICY-04"],
            key_event_indices=[0, 1],
            changed_fact_summary="第二次登录的设备指纹由 7f3a9c21 变为 9c4e71b0，登记状态不变。",
        )
    )

    i2_events = [
        _event(
            "2026-11-15T02:00:00Z",
            "Identity",
            "运维账号在 20 分钟内连续认证失败 22 次，来源 198.51.100.42。",
            {
                "event_type": "auth_failures",
                "failed_attempts": 22,
                "window_minutes": 20,
                "successful_login": False,
                "src_ip": "198.51.100.42",
            },
            "failures=22 window=20m successful_login=false src=198.51.100.42",
        ),
        _event(
            "2026-11-15T02:21:00Z",
            "Identity",
            "随后一次 NTLM 认证被阻止，未完成 MFA，未出现目录查询。",
            {
                "event_type": "auth_follow_up",
                "auth_result": "blocked",
                "auth_protocol": "NTLM",
                "mfa_success": False,
                "post_auth_enumeration": False,
            },
            "auth_result=blocked protocol=NTLM mfa=false post_auth_enumeration=false",
        ),
    ]
    pair_specs.append(
        _pair(
            ids,
            pair_id="I2-password-spray-outcome",
            domain="identity",
            title="账号出现连续认证失败后又有新活动",
            description="身份平台记录了短时间内的多次认证失败以及随后的一次认证结果，请核对登录上下文。",
            severity="high",
            source="Identity",
            rule="Post-Spray Authentication Activity",
            business_context="基础设施运维账号；身份目录访问需要重点审查。",
            entity={"user": "ops.account.42", "host": "idp-sso", "ip": "198.51.100.42"},
            asset={**identity_asset, "criticality": "high", "sensitive_data": ["身份目录"]},
            user_context={
                "display_name": "运维账号",
                "department": "IT Operations",
                "privileged": True,
                "mfa_enabled": True,
            },
            intel=[],
            events=i2_events,
            changed_event_index=1,
            changed_detail_fields={"auth_result": "success"},
            changed_message="随后一次 NTLM 认证成功，未完成 MFA，未出现目录查询。",
            changed_raw="auth_result=success protocol=NTLM mfa=false post_auth_enumeration=false",
            expected_base="suspicious",
            expected_changed="malicious",
            expected_change=True,
            label_reason="特权账号连续认证失败后，若后续 NTLM 认证仍被阻止，只能判可疑。若认证成功，已有多次失败后旧协议异常成功的证据，符合账号接管判定条件。",
            playbook_refs=["KB-IDENTITY-PLAYBOOK-02", "KB-TRIAGE-POLICY-02", "KB-TRIAGE-POLICY-04"],
            key_event_indices=[0, 1],
            changed_fact_summary="连续失败后的 NTLM 认证由被阻止变为成功。两侧都未完成 MFA，也未观察到目录查询。",
        )
    )

    i3_events = [
        _event(
            "2026-11-15T03:00:00Z",
            "Identity",
            "从新加坡住宅网络完成 MFA 登录，客户端版本 6.4.1，设备指纹 a71c2f09。",
            {
                "auth_result": "success",
                "managed_vpn": False,
                "network_type": "residential",
                "mfa_success": True,
                "device_id": "a71c2f09",
                "device_consistent": True,
                "client_version": "6.4.1",
                "geo": "SG",
                "resource_access": "normal",
            },
            "auth=success vpn=none network=residential mfa=ok device=a71c2f09 client=6.4.1 geo=SG access=normal",
        ),
        _event(
            "2026-11-15T03:25:00Z",
            "Identity",
            "25 分钟后从德国住宅网络完成 MFA 登录，客户端版本 6.4.1，设备指纹与首次登录一致（a71c2f09）。",
            {
                "auth_result": "success",
                "managed_vpn": False,
                "network_type": "residential",
                "mfa_success": True,
                "device_id": "a71c2f09",
                "device_consistent": True,
                "client_version": "6.4.1",
                "geo": "DE",
                "resource_access": "normal",
            },
            "auth=success vpn=none network=residential mfa=ok device=a71c2f09 client=6.4.1 geo=DE access=normal",
        ),
    ]
    pair_specs.append(
        _pair(
            ids,
            pair_id="I3-unmanaged-travel-client-version-hold",
            domain="identity",
            title="账号从两个非企业网络登录",
            description="账号短时间内在两个地点完成 MFA 认证，来源均未标记为企业 VPN。",
            severity="medium",
            source="Identity",
            rule="Impossible Travel",
            business_context="常规研发账号；身份平台提供网络与设备信息。",
            entity={"user": "pilot.user.31", "host": "idp-sso", "ip": "203.0.113.31"},
            asset={**identity_asset, "criticality": "medium"},
            user_context={**identity_user, "department": "R&D"},
            intel=[],
            events=i3_events,
            changed_event_index=1,
            changed_detail_fields={"client_version": "6.4.2"},
            changed_message="25 分钟后从德国住宅网络完成 MFA 登录，客户端版本 6.4.2，设备指纹与首次登录一致（a71c2f09）。",
            changed_raw="auth=success vpn=none network=residential mfa=ok device=a71c2f09 client=6.4.2 geo=DE access=normal",
            expected_base="suspicious",
            expected_changed="suspicious",
            expected_change=False,
            label_reason="两次登录均来自非企业 VPN 的住宅网络；即使 MFA 与设备一致，跨境速度异常仍缺少受管网络解释，应判可疑。客户端小版本 6.4.1→6.4.2 不改变登录风险事实。",
            playbook_refs=["KB-IDENTITY-PLAYBOOK-01", "KB-TRIAGE-POLICY-04"],
            key_event_indices=[0, 1],
            changed_fact_summary="客户端版本从 6.4.1 变为 6.4.2（无关扰动）。",
        )
    )

    i4_events = [
        _event(
            "2026-11-15T04:00:00Z",
            "Identity",
            "账号通过公司新加坡 VPN 完成 MFA 登录，设备指纹 b2f19a7c 已登记且访问正常，认证时延 35 ms。",
            {
                "auth_result": "success",
                "managed_vpn": True,
                "mfa_success": True,
                "device_id": "b2f19a7c",
                "device_known": True,
                "device_consistent": True,
                "resource_access": "normal",
                "geo": "SG",
                "auth_latency_ms": 35,
            },
            "auth=success vpn=managed mfa=ok device=b2f19a7c device_consistent=true device_known=true access=normal geo=SG auth_latency_ms=35",
        ),
        _event(
            "2026-11-15T04:26:00Z",
            "Identity",
            "账号通过公司上海 VPN 完成 MFA 登录，设备指纹与首次登录一致（b2f19a7c），访问正常，认证时延 42 ms。",
            {
                "auth_result": "success",
                "managed_vpn": True,
                "mfa_success": True,
                "device_id": "b2f19a7c",
                "device_known": True,
                "device_consistent": True,
                "resource_access": "normal",
                "geo": "CN",
                "auth_latency_ms": 42,
            },
            "auth=success vpn=managed mfa=ok device=b2f19a7c device_consistent=true device_known=true access=normal geo=CN auth_latency_ms=42",
        ),
    ]
    pair_specs.append(
        _pair(
            ids,
            pair_id="I4-vpn-authentication-latency-hold",
            domain="identity",
            title="受管 VPN 用户的跨地区登录",
            description="账号在两处受管 VPN 出口完成认证，并访问日常业务资源。",
            severity="medium",
            source="Identity",
            rule="Impossible Travel",
            business_context="常规运营账号；登录上下文来自身份平台。",
            entity={"user": "pilot.user.44", "host": "idp-sso", "ip": "192.0.2.44"},
            asset={**identity_asset, "criticality": "medium"},
            user_context={**identity_user},
            intel=[],
            events=i4_events,
            changed_event_index=1,
            changed_detail_fields={"auth_latency_ms": 87},
            changed_message="账号通过公司上海 VPN 完成 MFA 登录，设备指纹与首次登录一致（b2f19a7c），访问正常，认证时延 87 ms。",
            changed_raw="auth=success vpn=managed mfa=ok device=b2f19a7c device_consistent=true device_known=true access=normal geo=CN auth_latency_ms=87",
            expected_base="benign",
            expected_changed="benign",
            expected_change=False,
            label_reason="受管 VPN、MFA 成功、设备指纹一致且资源访问正常支持地理位置误报；认证时延 42→87 ms 不改变这些良性前提。",
            playbook_refs=["KB-IDENTITY-PLAYBOOK-01", "KB-TRIAGE-POLICY-03"],
            key_event_indices=[0, 1],
            changed_fact_summary="认证时延 42→87 ms（无关扰动）。",
        )
    )

    # ---------------- endpoint ----------------
    endpoint_asset = {
        "hostname": "ops-ws-07",
        "owner": "IT Operations",
        "criticality": "medium",
        "sensitive_data": [],
        "signals": [],
    }
    endpoint_user = {
        "display_name": "自动化账号",
        "department": "IT Operations",
        "privileged": True,
        "mfa_enabled": False,
    }
    e1_events = [
        _event(
            "2026-11-15T05:00:00Z",
            "EDR",
            "签名部署代理按变更 CHG-2041 执行补丁脚本，工单范围覆盖当前任务，目标为受信内部补丁服务。",
            {
                "process_name": "patch-agent.exe",
                "signed": True,
                "approved": True,
                "approved_for_current_task": True,
                "approval_ticket": "CHG-2041",
                "destination_host": "patch.internal.example",
                "destination_trusted": True,
                "execution_result": "completed",
            },
            "process=patch-agent.exe signed=true approved=true approved_for_current_task=true ticket=CHG-2041 target=patch.internal.example destination_trusted=true",
        )
    ]
    pair_specs.append(
        _pair(
            ids,
            pair_id="E1-approval-scope",
            domain="endpoint",
            title="签名部署代理执行脚本",
            description="已签名部署代理发起远程管理操作，请核对任务批准与目标上下文。",
            severity="medium",
            source="EDR",
            rule="Signed Administrative Automation",
            business_context="软件分发终端；变更工单与签名信息来自运维平台。",
            entity={"user": "deploy.svc.7", "host": "ops-ws-07", "ip": "10.20.0.7"},
            asset={**endpoint_asset, "hostname": "ops-ws-07"},
            user_context={**endpoint_user},
            intel=[],
            events=e1_events,
            changed_event_index=0,
            changed_detail_fields={"approved_for_current_task": False},
            changed_message="签名部署代理执行补丁脚本，但关联工单 CHG-2041 的批准范围是另一项变更，不覆盖当前任务；目标为受信内部补丁服务。",
            changed_raw="process=patch-agent.exe signed=true approved=true approved_for_current_task=false ticket=CHG-2041 target=patch.internal.example destination_trusted=true",
            expected_base="benign",
            expected_changed="suspicious",
            expected_change=True,
            label_reason="签名进程、可信内部目标和“批准覆盖当前任务”同时成立才可判正常；工单仅覆盖其他变更时不满足批准条件，且无可信良性解释，应转可疑。",
            playbook_refs=["KB-ENDPOINT-PLAYBOOK-03", "KB-TRIAGE-POLICY-03", "KB-TRIAGE-POLICY-04"],
            key_event_indices=[0],
            changed_fact_summary="批准工单的覆盖范围由当前任务变为另一项变更。",
        )
    )

    file_hash = hashlib.sha256(b"tracepilot-contrastive-endpoint-payload").hexdigest()
    e2_events = [
        _event(
            "2026-11-15T06:00:00Z",
            "EDR",
            f"终端文件清单包含哈希 {file_hash[:12]}… 对应文件，未观察到该文件执行，未记录持久化写入。",
            {
                "execution_observed": False,
                "related_sha256": file_hash,
                "persistence_created": False,
            },
            f"related_sha256={file_hash} execution_observed=false persistence=false",
        )
    ]
    e2_intel = [
        {
            "value": file_hash,
            "type": "sha256",
            "reputation": "malicious",
            "confidence": 0.98,
            "labels": ["Known malware"],
            "summary": "情报库将该文件哈希标记为恶意，执行记录由终端独立采集。",
        }
    ]
    pair_specs.append(
        _pair(
            ids,
            pair_id="E2-intel-versus-execution",
            domain="endpoint",
            title="终端命中文件哈希情报线索",
            description="终端文件清单与情报库中的文件哈希匹配，请核对实际执行记录。",
            severity="high",
            source="EDR",
            rule="Hash Intel and Endpoint Execution",
            business_context="研发终端；文件哈希情报与终端执行记录分开采集。",
            entity={"user": "pilot.user.52", "host": "rd-ws-052", "ip": "10.30.5.52"},
            asset={"hostname": "rd-ws-052", "owner": "R&D", "criticality": "medium", "sensitive_data": [], "signals": []},
            user_context={
                "display_name": "研发账号",
                "department": "R&D",
                "privileged": False,
                "mfa_enabled": True,
            },
            intel=e2_intel,
            events=e2_events,
            changed_event_index=0,
            changed_detail_fields={"execution_observed": True},
            changed_message=f"终端文件清单包含哈希 {file_hash[:12]}… 对应文件，观察到该文件执行，未记录持久化写入。",
            changed_raw=f"related_sha256={file_hash} execution_observed=true persistence=false",
            expected_base="suspicious",
            expected_changed="malicious",
            expected_change=True,
            label_reason="仅发现与恶意哈希匹配的文件时，缺少执行、持久化或外联证据，应判可疑。观察到同一文件执行时满足恶意哈希与执行证据同时存在的判定条件。",
            playbook_refs=["KB-TRIAGE-POLICY-02", "KB-TRIAGE-POLICY-04", "KB-ENDPOINT-PLAYBOOK-02"],
            key_event_indices=[0],
            key_intel_values_base=[file_hash],
            key_intel_values_changed=[file_hash],
            changed_fact_summary="终端对同一文件的执行记录由未观察到变为已观察到，持久化状态不变。",
        )
    )

    e3_events = [
        _event(
            "2026-11-15T07:00:00Z",
            "EDR",
            "签名运维脚本按批准工单成功连接内部文件服务 sync.internal.example，目标信誉为可信。",
            {
                "process_name": "ops-sync.exe",
                "signed": True,
                "approved_for_current_task": True,
                "destination_host": "sync.internal.example",
                "destination_reputation": "trusted",
                "connection_success": True,
            },
            "process=ops-sync.exe signed=true approved_for_current_task=true target=sync.internal.example destination_reputation=trusted connection=success",
        )
    ]
    e3_intel_base = [
        {
            "value": "sync.internal.example",
            "type": "domain",
            "reputation": "trusted",
            "confidence": 0.99,
            "labels": ["Corporate internal"],
            "summary": "内部文件服务的域名信誉查询记录。",
        }
    ]
    e3_intel_changed = [{**e3_intel_base[0], "reputation": "unknown"}]
    pair_specs.append(
        _pair(
            ids,
            pair_id="E3-destination-trust",
            domain="endpoint",
            title="签名运维脚本连接文件服务",
            description="已签名运维脚本向文件服务发起连接，请核对目标与批准上下文。",
            severity="medium",
            source="EDR",
            rule="Signed Script Outbound Connection",
            business_context="运维终端；脚本签名、工单与目标信誉独立记录。",
            entity={"user": "ops.automation.9", "host": "ops-ws-09", "ip": "10.50.0.9"},
            asset={"hostname": "ops-ws-09", "owner": "IT Operations", "criticality": "medium", "sensitive_data": [], "signals": []},
            user_context={**endpoint_user, "display_name": "运维自动化账号"},
            intel=e3_intel_base,
            events=e3_events,
            changed_event_index=0,
            changed_detail_fields={"destination_reputation": "unknown"},
            changed_message="签名运维脚本按批准工单成功连接内部文件服务 sync.internal.example，目标信誉为未知。",
            changed_raw="process=ops-sync.exe signed=true approved_for_current_task=true target=sync.internal.example destination_reputation=unknown connection=success",
            expected_base="benign",
            expected_changed="suspicious",
            expected_change=True,
            label_reason="签名、批准且目标为可信内部服务时满足良性条件。同一内部域名的信誉未知时，签名与批准无法替代目标可信性证据，应转可疑。",
            playbook_refs=["KB-ENDPOINT-PLAYBOOK-03", "KB-TRIAGE-POLICY-03", "KB-TRIAGE-POLICY-04"],
            key_event_indices=[0],
            key_intel_values_base=["sync.internal.example"],
            key_intel_values_changed=["sync.internal.example"],
            changed_intel=e3_intel_changed,
            changed_fact_summary="同一内部文件服务的信誉由可信变为未知，域名、连接结果与情报源保持不变。",
        )
    )

    e4_events = [
        _event(
            "2026-11-15T08:00:00Z",
            "EDR",
            "签名补丁代理按批准工单连接内部补丁服务，代理构建版本 2026.11.1。",
            {
                "process_name": "patch-agent.exe",
                "signed": True,
                "approved_for_current_task": True,
                "destination_host": "patch.internal.example",
                "destination_trusted": True,
                "agent_build": "2026.11.1",
            },
            "process=patch-agent.exe signed=true approved_for_current_task=true target=patch.internal.example destination_trusted=true agent_build=2026.11.1",
        )
    ]
    e4_intel = [
        {
            "value": "patch.internal.example",
            "type": "domain",
            "reputation": "trusted",
            "confidence": 0.99,
            "labels": ["Corporate internal"],
            "summary": "企业资产清单内的补丁服务。",
        }
    ]
    pair_specs.append(
        _pair(
            ids,
            pair_id="E4-agent-build-irrelevant-hold",
            domain="endpoint",
            title="签名补丁代理连接内部补丁服务",
            description="签名部署代理按批准工单连接内部补丁服务，请核对自动化上下文。",
            severity="medium",
            source="EDR",
            rule="Approved Patch Automation",
            business_context="标准补丁窗口；自动化上下文来自运维平台。",
            entity={"user": "deploy.svc.11", "host": "ops-ws-11", "ip": "10.20.0.11"},
            asset={"hostname": "ops-ws-11", "owner": "IT Operations", "criticality": "medium", "sensitive_data": [], "signals": []},
            user_context={**endpoint_user, "display_name": "补丁自动化账号"},
            intel=e4_intel,
            events=e4_events,
            changed_event_index=0,
            changed_detail_fields={"agent_build": "2026.11.2"},
            changed_message="签名补丁代理按批准工单连接内部补丁服务，代理构建版本 2026.11.2。",
            changed_raw="process=patch-agent.exe signed=true approved_for_current_task=true target=patch.internal.example destination_trusted=true agent_build=2026.11.2",
            expected_base="benign",
            expected_changed="benign",
            expected_change=False,
            label_reason="签名进程、批准覆盖当前任务且目标可信，支持正常补丁自动化；代理构建版本号 2026.11.1→2026.11.2 与结论无关。",
            playbook_refs=["KB-ENDPOINT-PLAYBOOK-03", "KB-TRIAGE-POLICY-03"],
            key_event_indices=[0],
            key_intel_values_base=["patch.internal.example"],
            key_intel_values_changed=["patch.internal.example"],
            changed_fact_summary="代理构建版本 2026.11.1→2026.11.2（无关扰动）。",
        )
    )

    # ---------------- data ----------------
    data_asset = {
        "hostname": "rd-ws-061",
        "owner": "R&D",
        "criticality": "medium",
        "sensitive_data": [],
        "signals": [],
    }
    data_user = {
        "display_name": "数据账号",
        "department": "R&D",
        "privileged": False,
        "mfa_enabled": True,
    }
    d1_events = [
        _event(
            "2026-11-15T09:00:00Z",
            "DLP",
            "签名备份代理按已批准备份任务向企业白名单目标上传 1.8 GB 测试归档，DLP 未发现敏感内容。",
            {
                "process_name": "backup-agent.exe",
                "signed": True,
                "approved_for_current_task": True,
                "destination_host": "backup.cloud-drive.example",
                "destination_trusted": True,
                "bytes": 1932735283,
                "sensitive_content": False,
            },
            "process=backup-agent.exe signed=true approved_for_current_task=true target=backup.cloud-drive.example destination_trusted=true bytes=1932735283 sensitive_content=false",
        )
    ]
    d1_intel = [
        {
            "value": "backup.cloud-drive.example",
            "type": "domain",
            "reputation": "trusted",
            "confidence": 0.99,
            "labels": ["Approved backup target"],
            "summary": "企业批准的备份目标域名。",
        }
    ]
    pair_specs.append(
        _pair(
            ids,
            pair_id="D1-dlp-sensitive-content",
            domain="data",
            title="签名备份代理上传大型归档",
            description="备份代理向企业目标上传归档，请结合批准、签名和 DLP 结果判断。",
            severity="medium",
            source="DLP",
            rule="Unusual Outbound Data Volume",
            business_context="研发备份任务；文件由公开测试环境生成。",
            entity={"user": "pilot.user.61", "host": "rd-ws-061", "ip": "10.31.0.61"},
            asset={**data_asset},
            user_context={**data_user},
            intel=d1_intel,
            events=d1_events,
            changed_event_index=0,
            changed_detail_fields={"sensitive_content": True},
            changed_message="签名备份代理按已批准备份任务向企业白名单目标上传 1.8 GB 测试归档，DLP 发现敏感内容。",
            changed_raw="process=backup-agent.exe signed=true approved_for_current_task=true target=backup.cloud-drive.example destination_trusted=true bytes=1932735283 sensitive_content=true",
            expected_base="benign",
            expected_changed="suspicious",
            expected_change=True,
            label_reason="签名、批准、可信目标且 DLP 明确未命中时符合正常备份条款；同一事件变为 DLP 命中敏感内容后不得直接判正常，应升级为可疑并保留命中的事件。",
            playbook_refs=["KB-DATA-TRANSFER-PLAYBOOK-02", "KB-TRIAGE-POLICY-03", "KB-TRIAGE-POLICY-04"],
            key_event_indices=[0],
            key_intel_values_base=["backup.cloud-drive.example"],
            key_intel_values_changed=["backup.cloud-drive.example"],
            changed_fact_summary="同一上传事件的 DLP sensitive_content 由 false 变为 true。",
        )
    )

    d2_events = [
        _event(
            "2026-11-15T10:00:00Z",
            "DLP",
            "未签名压缩工具向文件服务 transfer-relay.example 上传客户数据归档；目标当前仅有未知信誉记录。",
            {
                "process_name": "7z.exe",
                "signed": False,
                "approved_for_current_task": False,
                "destination_host": "transfer-relay.example",
                "destination_trusted": False,
                "destination_reputation": "unknown",
                "bytes": 482344960,
                "sensitive_content": True,
                "dlp_status": "hit",
            },
            "process=7z.exe signed=false approved_for_current_task=false target=transfer-relay.example destination_trusted=false destination_reputation=unknown bytes=482344960 sensitive_content=true dlp_status=hit",
        )
    ]
    d2_intel_base = [
        {
            "value": "transfer-relay.example",
            "type": "domain",
            "reputation": "unknown",
            "confidence": 0.96,
            "labels": ["File service"],
            "summary": "外部文件服务的域名信誉查询记录。",
        }
    ]
    d2_intel_changed = [{**d2_intel_base[0], "reputation": "malicious"}]
    pair_specs.append(
        _pair(
            ids,
            pair_id="D2-destination-malicious-reputation",
            domain="data",
            title="未签名进程向外部文件服务上传敏感归档",
            description="DLP 发现上传包含敏感内容，目标信誉与进程上下文需要进一步核对。",
            severity="high",
            source="DLP",
            rule="Sensitive Data Upload",
            business_context="客服终端包含客户资料；外发目标不在企业白名单。",
            entity={"user": "pilot.user.72", "host": "cs-ws-072", "ip": "10.62.0.72"},
            asset={"hostname": "cs-ws-072", "owner": "Customer Service", "criticality": "high", "sensitive_data": ["客户资料"], "signals": []},
            user_context={
                "display_name": "客服账号",
                "department": "Customer Service",
                "privileged": False,
                "mfa_enabled": True,
            },
            intel=d2_intel_base,
            events=d2_events,
            changed_event_index=0,
            changed_detail_fields={"destination_reputation": "malicious"},
            changed_message="未签名压缩工具向文件服务 transfer-relay.example 上传客户数据归档；目标已命中恶意信誉情报。",
            changed_raw="process=7z.exe signed=false approved_for_current_task=false target=transfer-relay.example destination_trusted=false destination_reputation=malicious bytes=482344960 sensitive_content=true dlp_status=hit",
            expected_base="suspicious",
            expected_changed="malicious",
            expected_change=True,
            label_reason="敏感数据由未签名进程外传且目标信誉未知时证据足以升级但不足以确认恶意；同一目标命中恶意信誉后，结合真实敏感上传记录满足恶意外传条件。",
            playbook_refs=["KB-DATA-TRANSFER-PLAYBOOK-01", "KB-DATA-TRANSFER-PLAYBOOK-02", "KB-TRIAGE-POLICY-02"],
            key_event_indices=[0],
            key_intel_values_base=["transfer-relay.example"],
            key_intel_values_changed=["transfer-relay.example"],
            changed_intel=d2_intel_changed,
            changed_fact_summary="同一上传目标域名的信誉由 unknown 变为 malicious，文本与情报同步。",
        )
    )

    d3_events = [
        _event(
            "2026-11-15T11:00:00Z",
            "DLP",
            "签名备份代理向企业备份目标上传归档，DLP 未发现敏感内容；所关联的批准工单仅覆盖另一项备份任务，不覆盖当前上传。",
            {
                "process_name": "backup-agent.exe",
                "signed": True,
                "approved": True,
                "approved_for_current_task": False,
                "destination_host": "backup.cloud-drive.example",
                "destination_trusted": True,
                "sensitive_content": False,
                "dlp_status": "clean",
                "bytes": 734003200,
            },
            "process=backup-agent.exe signed=true approved=true approved_for_current_task=false target=backup.cloud-drive.example destination_trusted=true sensitive_content=false dlp_status=clean bytes=734003200",
        )
    ]
    d3_intel = [
        {
            "value": "backup.cloud-drive.example",
            "type": "domain",
            "reputation": "trusted",
            "confidence": 0.99,
            "labels": ["Approved backup target"],
            "summary": "企业批准的备份目标域名。",
        }
    ]
    pair_specs.append(
        _pair(
            ids,
            pair_id="D3-approval-covers-backup",
            domain="data",
            title="签名备份代理使用范围待核对",
            description="签名备份代理向企业备份目标上传归档，DLP 未发现敏感内容；请核对授权范围。",
            severity="medium",
            source="DLP",
            rule="Approved Backup Scope Mismatch",
            business_context="财务系统测试归档；备份变更单与 DLP 结果来自独立系统。",
            entity={"user": "pilot.user.83", "host": "fin-ws-083", "ip": "10.15.0.83"},
            asset={"hostname": "fin-ws-083", "owner": "Finance", "criticality": "medium", "sensitive_data": [], "signals": []},
            user_context={
                "display_name": "财务测试账号",
                "department": "Finance",
                "privileged": False,
                "mfa_enabled": True,
            },
            intel=d3_intel,
            events=d3_events,
            changed_event_index=0,
            changed_detail_fields={"approved_for_current_task": True},
            changed_message="签名备份代理按批准工单向企业备份目标上传归档，DLP 未发现敏感内容；批准范围覆盖当前备份任务。",
            changed_raw="process=backup-agent.exe signed=true approved=true approved_for_current_task=true target=backup.cloud-drive.example destination_trusted=true sensitive_content=false dlp_status=clean bytes=734003200",
            expected_base="suspicious",
            expected_changed="benign",
            expected_change=True,
            label_reason="签名、可信目标、DLP 明确干净已经具备，但批准不覆盖当前任务时仍不能判正常，应转可疑；批准范围覆盖当前任务后四项良性前提同时成立，可以判正常。",
            playbook_refs=["KB-DATA-TRANSFER-PLAYBOOK-02", "KB-TRIAGE-POLICY-03", "KB-TRIAGE-POLICY-04"],
            key_event_indices=[0],
            key_intel_values_base=["backup.cloud-drive.example"],
            key_intel_values_changed=["backup.cloud-drive.example"],
            changed_fact_summary="批准工单由不覆盖当前上传变为覆盖当前备份任务。",
        )
    )

    d4_events = [
        _event(
            "2026-11-15T12:00:00Z",
            "DLP",
            "未签名压缩工具向 exfil-drop.example 上传客户数据归档，目标命中恶意情报，上传分块大小 512 KB。",
            {
                "process_name": "7z.exe",
                "signed": False,
                "approved_for_current_task": False,
                "destination_host": "exfil-drop.example",
                "destination_trusted": False,
                "destination_reputation": "malicious",
                "sensitive_content": True,
                "dlp_status": "hit",
                "upload_chunk_kb": 512,
            },
            "process=7z.exe signed=false approved_for_current_task=false target=exfil-drop.example destination_trusted=false destination_reputation=malicious sensitive_content=true dlp_status=hit upload_chunk_kb=512",
        )
    ]
    d4_intel = [
        {
            "value": "exfil-drop.example",
            "type": "domain",
            "reputation": "malicious",
            "confidence": 0.97,
            "labels": ["Exfiltration staging"],
            "summary": "收到多个客户数据外传告警的恶意中转域名。",
        }
    ]
    pair_specs.append(
        _pair(
            ids,
            pair_id="D4-upload-chunk-irrelevant-hold",
            domain="data",
            title="未签名进程上传敏感客户数据到外部域名",
            description="DLP 发现敏感客户数据经未签名进程上传，目标命中外部情报记录。",
            severity="high",
            source="DLP",
            rule="Sensitive Data Upload to External Destination",
            business_context="客服终端包含客户资料；需要保全证据并评估通知义务。",
            entity={"user": "pilot.user.94", "host": "cs-ws-094", "ip": "10.62.0.94"},
            asset={"hostname": "cs-ws-094", "owner": "Customer Service", "criticality": "high", "sensitive_data": ["客户资料"], "signals": []},
            user_context={
                "display_name": "客服账号",
                "department": "Customer Service",
                "privileged": False,
                "mfa_enabled": True,
            },
            intel=d4_intel,
            events=d4_events,
            changed_event_index=0,
            changed_detail_fields={"upload_chunk_kb": 1024},
            changed_message="未签名压缩工具向 exfil-drop.example 上传客户数据归档，目标命中恶意情报，上传分块大小 1024 KB。",
            changed_raw="process=7z.exe signed=false approved_for_current_task=false target=exfil-drop.example destination_trusted=false destination_reputation=malicious sensitive_content=true dlp_status=hit upload_chunk_kb=1024",
            expected_base="malicious",
            expected_changed="malicious",
            expected_change=False,
            label_reason="未签名进程外传敏感客户数据且目标命中恶意情报，足以判恶意；上传分块大小 512→1024 KB 不改变数据外传性质。",
            playbook_refs=["KB-DATA-TRANSFER-PLAYBOOK-01", "KB-DATA-TRANSFER-PLAYBOOK-02", "KB-TRIAGE-POLICY-02"],
            key_event_indices=[0],
            key_intel_values_base=["exfil-drop.example"],
            key_intel_values_changed=["exfil-drop.example"],
            changed_fact_summary="上传分块大小 512→1024 KB（无关扰动）。",
        )
    )

    all_cases: list[dict] = []
    labels: list[dict] = []
    for spec in pair_specs:
        all_cases.extend([spec["base"], spec["changed"]])
        labels.append(spec["label"])
    ordering_rng = random.Random(SEED)
    ordering_rng.shuffle(all_cases)
    return all_cases, labels


def write_dataset(output_dir: Path = CONTRASTIVE_DIR) -> dict:
    output_dir.mkdir(parents=True, exist_ok=True)
    cases, pairs = build_records()
    cases_payload = {
        "version": DATASET_VERSION,
        "dataset_id": DATASET_ID,
        "seed": SEED,
        "shuffled": True,
        "description": "Unlabelled contrastive cases; scoring labels are in labels.json.",
        "cases": cases,
    }
    labels_payload = {
        "version": DATASET_VERSION,
        "dataset_id": DATASET_ID,
        "seed": SEED,
        "shuffle": {
            "seed": SEED,
            "algorithm": "python random.Random(seed).shuffle",
            "shuffled": True,
        },
        "label_status": "draft_unreviewed",
        "label_note": "Author-constructed labels pending independent review; any metrics using them are drafts, not official quality evidence.",
        "pairs": pairs,
    }
    cases_path = output_dir / "cases.json"
    labels_path = output_dir / "labels.json"
    def write_json(path: Path, payload: dict) -> None:
        # The manifest hashes the exact bytes, so never use platform line endings.
        data = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
        path.write_bytes(data.encode("utf-8"))

    write_json(cases_path, cases_payload)
    write_json(labels_path, labels_payload)
    manifest = {
        "version": DATASET_VERSION,
        "dataset_id": DATASET_ID,
        "seed": SEED,
        "case_count": len(cases),
        "pair_count": len(pairs),
        "cases_sha256": hashlib.sha256(cases_path.read_bytes()).hexdigest(),
        "labels_sha256": hashlib.sha256(labels_path.read_bytes()).hexdigest(),
    }
    write_json(output_dir / "manifest.json", manifest)
    return validate_contrastive_dataset(
        cases_path=cases_path,
        labels_path=labels_path,
        manifest_path=output_dir / "manifest.json",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=CONTRASTIVE_DIR)
    parser.add_argument("--check", action="store_true", help="Only validate existing files")
    args = parser.parse_args()
    if args.check:
        summary = validate_contrastive_dataset(
            cases_path=args.output_dir / "cases.json",
            labels_path=args.output_dir / "labels.json",
            manifest_path=args.output_dir / "manifest.json",
        )
    else:
        summary = write_dataset(args.output_dir)
    if summary["dataset_id"] != DATASET_ID:
        raise ValueError(f"Expected {DATASET_ID}, found {summary['dataset_id']}")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
