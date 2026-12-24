# 证据、风险评分与引用政策

## 证据编号

遥测事件使用稳定事件 ID，例如 `EV-042-03`。工具返回的每个事件 ID 都可以作为 `evidence_ids` 引用。

知识库使用稳定 chunk ID。检索结果中的 `KB-*` 编号可以作为 `citation_ids` 引用。

## 风险信号

风险评分由严重度基础分和信号权重组成：

- malicious_ioc: +28
- malicious_hash: +28
- suspicious_process_chain: +16
- persistence: +10
- sensitive_asset: +8
- successful_legacy_auth: +14
- many_failures: +8
- periodic_beaconing: +14
- impossible_travel: +12
- sensitive_data_transfer: +12
- corporate_vpn: -22
- mfa_success: -4
- approved_automation: -18
- signed_process: -4
- trusted_destination: -8

原始分最终限制在 1 到 99。
当结构化事实阻断良性结论时，风险分不得低于该告警的严重度基础分（critical 58、high 44、medium 30、low 16）。

## 证据校验

最终报告中的每个 evidence ID 必须来自 `search_telemetry` 或 `get_entity_context` 的返回结果。每个 citation ID 必须来自 `search_security_knowledge`。

无法解析的 ID 应标记为无效引用，不能静默删除后伪装成正常结果。

## 模型约束

模型可以决定调查顺序和组织摘要，但不能修改工具返回的原始字段。模型必须明确列出遥测缺口，并保持高风险动作的人工批准边界。
