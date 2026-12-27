# 用一份 Windows 服务日志验证导入

[项目首页](../README.md) · [数据转换器](../python/tracepilot_agent/attack_data.py) · [解析测试](../python/tests/test_attack_data.py)

此案例使用 Splunk Attack Data 的 [First Time Windows Service 实验](https://research.splunk.com/attack_data/cc9b2672-efc9-11eb-926b-550bf0943fbb/)。仓库只保留转换器、合成测试和复现实验的方法。原始日志与转换后的事件留在本地。

## 复现步骤

1. 查看[来源许可](https://github.com/splunk/attack_data/blob/master/LICENSE)，将[原始 Windows 文本日志](https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/suspicious_behaviour/first_time_windows_service/windows-system.log)保存到项目根目录的 `data/windows-system.log`。需要时先创建 `data` 文件夹。
2. 在已安装依赖的环境中执行以下单行命令。源文件哈希不一致时转换器会拒绝处理，请核对上游版本。输出文件已存在时需要换用新文件名。

```bash
python scripts/prepare_attack_data.py --input data/windows-system.log --contains "Example Service" --alert-id ALT-EXT-SPLUNK-001 --output data/imports/service.json --expected-sha256 56133cf80e8f10379fb401599752699aee138ccf56716ee178d96918e6e05210
```

3. 运行 `python scripts/demo.py`，打开终端打印的 API 文档地址。在 `POST /v1/cases/import` 下选择 **Try it out**，粘贴 `service.json` 的文件内容并执行。`service.provenance.json` 仅保存来源、哈希和筛选条件。
4. 刷新工作台，搜索“Windows 服务变更待调查”并使用离线调查。也可以在同一 API 文档下对 `POST /v1/triage` 提交以下请求。

```json
{
  "alert_id": "ALT-EXT-SPLUNK-001",
  "provider": "offline",
  "use_rag": true
}
```

## 历史观察记录

下列记录来自旧版本。当前版本在校验引用编号的基础上，还会检查专用手册的领域。对终端告警引用身份手册会触发纠错，未修正则转交人工复核。

2026-12-24 在本地使用上述摘要对应的文件复跑。解析 1,059 条 Windows 记录，筛选到 3 条相关事件，导入和调查均返回 HTTP 200。报告包含 3 个证据快照，离线判定为 `suspicious`，程序校验为 `ok`。

报告引用了 `KB-IDENTITY-PLAYBOOK-04` 和 `KB-TRIAGE-POLICY-01`。第一段是账号响应建议，无法直接解释服务变更。`telemetry_gaps` 也为空。分析师仍需要确认服务来源、变更审批和关联进程。这个例子用于检查导入与证据回放，告警由人工组装，缺少独立真值，未纳入准确率统计。

转换器面向包含时间行、`LogName`、`EventCode` 和 `Message` 的 Windows 文本导出。它不解析二进制 EVTX、XML 或 PCAP。若匹配到多台主机，需用 `--host` 缩小范围。原始时间的时区未确认。
