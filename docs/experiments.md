# 如何复核 TracePilot 的评测

[项目首页](../README.md) · [数据集与历史评测](evaluation.md) · [独立标注指南](annotation-guidelines.md)

## 先明确在验证什么

| 问题 | 运行方法 | 能得到的证据 |
| --- | --- | --- |
| 历史模型结果能否从逐条记录算出来 | `python scripts/verify_deepseek_archive.py` | 分组判定、两侧都对的样本对数、请求数、用量与估算金额 |
| 改动是否影响固定样本 | `python scripts/verify_results.py` | 内置案例、合成对照、检索基准和历史告警组复核的快照差异 |
| 关键反例是否仍能复现 | `python scripts/run_boundary_diagnostics.py --all` | [27 项诊断](../evaluations/diagnostics/boundary-diagnostics.json)，每项附输入差异、期望、实际表现和复现命令 |
| 评测过程能否中断、恢复、复算 | 下方模拟演练 | 任务、逐请求用量、重试与异常记录是否一致 |

以上命令都不需要 API 密钥。请从仓库根目录运行，安装步骤见[运行说明](running.md)。

## 历史模型实验

[2026 年 12 月 25 日的精简记录](../evaluations/deepseek-2026-12-25.json)保留实验配置、原始归档摘要、输入文件摘要、逐案例判定、手册编号和每次请求的用量。报告来自提交 `9e4b46b`，每组一轮。脚本从 12 对样本的草案标签重新统计一致数，核对每次调用的缓存命中与未命中之和、输入和输出之和、分组汇总以及全实验总量。复算能发现记录间的矛盾，无法替代供应商账单或独立标注。

手册组和取证组有三条判定不同。两条属于同一对跨地区登录样本，只改变了认证时延。另一条涉及可疑认证行为。相关样本不能作为三次独立重复实验。不能据此断言加入手册一定提升分诊质量。

## 模拟演练

[示例配置](../configs/evaluation/offline-drill.json)选取两个完整样本对、两个模拟模型和两轮重复。每轮有 4 个本地基线任务，加上 2 × 3 × 4 个模型任务，两轮合计 56 项。工具往返和纠错可能使一次调查产生多次请求。

```bash
python scripts/tracepilot.py experiment --config configs/evaluation/offline-drill.json --dry-run
python scripts/tracepilot.py experiment --config configs/evaluation/offline-drill.json --interrupt-after-tasks 7
python scripts/tracepilot.py experiment --config configs/evaluation/offline-drill.json --resume
python scripts/tracepilot.py recompute-experiment --experiment-dir output/evaluations/p0-offline-drill
```

第二条命令在第七项结束后主动退出，预期退出码为 130。在同一份配置、代码和输入下继续运行，已经完成的任务会跳过。若想完整重跑，请给前三条命令使用同一个新 `--experiment-id`，复算时也换成相应的目录。

打开实验目录里的 `report.html` 查看分组统计，再查 `cases.csv`、`failures.csv` 和 `results.json` 定位具体调查。判定与草案不一致也会列入失败清单，执行失败和判定错误分别统计。检查 `usage.json` 可区分本地、模拟、在线请求和缺失用量。推理 Token 已包含在输出中。估算金额按价目表计算，结算以账单为准。

恢复前程序会检查原目录、实验锁、已发布文件和请求台账。请求已发出但结果未确定时，任务进入 `pending_verification`。检查 `journal.jsonl`、可能出现的 `late_requests.jsonl` 和供应商记录后，再决定是否用 `--retry-pending --retry-task-id` 显式重试。迟到结果单独留档，不追写已发布的用量统计。

## 证据与引用的边界

- EC-01 与 EC-02 检查原始事件中的显式键值。签名、授权或目标信任被明确否认，或 DLP 明确命中时，不能仅凭正常信号放行。原文中的正向表述不能补齐缺失的结构化证据。
- CI-04 检查本次返回的专用手册与告警领域是否错配。编号有效仍可能触发纠错。共用政策和同领域手册的语义支持程度需要人核实。
- ID-03 只验证了离线确定性路径。在线模型处理不可信日志的能力尚未验证。

## 从新样本开始

先用自建夹具测试导入。支持 JSON、JSONL、CSV 和 Windows 文本。命令在本地生成案例和来源记录。

```bash
python scripts/import_dataset_case.py --input tests/fixtures/dataset_import/sample_logs.csv --output output/imports/csv-case.json --alert-id ALT-IMPORT-CSV --source-dataset synthetic --input-format csv --kind data --window-minutes 10
```

使用 `custom` 数据集时，将可观察的案例、标注和配对文件分开。划分时将同一事件链和近似重复放在同一侧。仓库附带的[划分清单](../evaluations/splits/)用于测试工程流程。看过预测、用于改规则的案例应留在开发集。没有人工审批的记录只参与执行统计或草案分析。

[在线模板](../configs/evaluation/live.example.json)和[示例价目](../configs/evaluation/pricing.example.json)含占位值。正式测试前冻结待测提交、手册、提示词、数据、模型参数与计价依据。只向已获授权的服务发送可公开或已脱敏的数据，密钥通过环境变量注入。

## 可选的容器部署

仓库提供 [Dockerfile](../Dockerfile) 和 [Compose 配置](../compose.yaml)。运行 `docker compose up --build -d` 后，从本机 3000 端口打开工作台，使用 `docker compose ps` 检查服务健康。默认使用离线模式，Python 服务和网关共享命名卷。容器构建、非 root 卷写入和重启回放尚待 Docker 环境验收。
