# 终端执行告警调查手册

## 文档投递与进程链

办公文档进程启动 PowerShell 是重点观察项。高可信危险链包括：

- `WINWORD.EXE`、`EXCEL.EXE` 等文档进程启动 `powershell.exe`、`wscript.exe` 或 `mshta.exe`。
- PowerShell 使用 `-w hidden`、`-nop`、`-c`、`IEX` 或 `DownloadString`。
- PowerShell 随后启动 `certutil.exe`、`rundll32.exe` 或 `regsvr32.exe` 执行二次下载。
- 下载脚本在临时目录落地，并创建 Run 键或计划任务实现持久化。

单个签名程序不能证明行为安全。PowerShell 和 certutil 是合法工具，也可能被攻击者滥用。

## 终端风险信号

- `suspicious_process_chain`：父子进程和命令行共同偏离正常办公行为。
- `persistence`：创建自启动项、计划任务或服务。
- `malicious_ioc`：IP、域名或哈希命中恶意情报。
- `sensitive_asset`：终端承载财务、客户或生产敏感资料。

## 近似正常活动

经批准的软件部署、补丁管理和签名自动化可能产生 PowerShell 进程。判断时需要确认签名、批准工单、目标域名和资产归属。当批准流程、签名进程和可信目标同时成立，才可降低为低风险。

## 建议响应

恶意终端活动通常需要隔离主机、撤销账号会话、检索全租户 IOC、采集进程和注册表证据。高风险操作必须人工批准。
