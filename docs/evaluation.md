# 评测方法、逐条结果与失败案例

[项目首页](../README.md) · [离线结果](../evaluations/offline.json) · [历史实验](../evaluations/historical-2026-11-08.json) · [评测实现](../python/tracepilot_agent/evaluation.py)

## 如何复算

按[安装说明](running.md)准备环境。在项目根目录用虚拟环境的 Python 执行以下命令，无需模型密钥。

```bash
python scripts/build_contrastive_pairs.py --check
python scripts/verify_results.py
```

[核验脚本](../scripts/verify_results.py)校对数据和手册的 SHA-256，重跑两个数据集的四个离线组与三个检索配置，按样本 ID 独立统计正确数，并重新检查历史仅告警组。默认模式不改写归档。快照保留判定、状态、证据和引用编号，排除了每次都会变化的时间、延迟和运行编号。退出码非零表示复算或比对失败。

若要查看完整工具返回和失败明细，可运行以下命令。报告写入本机 `output/evaluations/`，其中检索与历史复核报告使用固定文件名。

```bash
python scripts/tracepilot.py evaluate --provider offline --dataset legacy --full
python scripts/tracepilot.py evaluate --provider offline --dataset contrastive --full
python scripts/tracepilot.py retrieval-eval
python scripts/tracepilot.py recompute-alert-only --input evaluations/historical-2026-11-08.json
```

## 1 · 离线分诊回归

本次离线结果生成于 2026-12-24，使用 [Python 3.13 约束版本](../constraints-py313.txt)。每组覆盖全部样本各一次。正确数按预测与标签相等计算，失败保留在分母。`needs_review` 仍可以有正确的判定。程序通过率、判定正确率和恶意召回率分别计量。

| 组别 | 输入与决策 | 内置样本 | 对照样本 | 成对全对 | 应变更且两侧答对 |
| --- | --- | ---: | ---: | ---: | ---: |
| `deterministic_baseline` | Python 直接读取信号并执行规则 | 12/12 | 10/24 | 1/12 | 0/8 |
| `alert_only` | 只按告警严重度给出离线判断 | 4/12 | 12/24 | 2/12 | 0/8 |
| `agent_tools_only` | 读取事件和实体信息 | 12/12 | 10/24 | 1/12 | 0/8 |
| `agent_rag` | 增加手册检索和引用校验 | 12/12 | 10/24 | 1/12 | 0/8 |

[内置样本](../python/tracepilot_agent/data/benchmark.json)包含预填的 `signals`，部分信号直接对应决策条件。两个离线工具组与 Python 基线共享 [`_decide`](../python/tracepilot_agent/models.py)。离线模式适合验证取证与校验流程，工具组得分相同也不能推出在线模型使用 RAG 的收益。

[对照样本](../python/tracepilot_agent/data/contrastive_pairs/cases.json)将案例与[标签](../python/tracepilot_agent/data/contrastive_pairs/labels.json)分开存放，使用固定种子生成并打乱顺序。12 对覆盖身份、终端和数据传输，每类 4 对。8 对改变应影响结论的事实，4 对只改无关条件。标签由构造者给出，状态为 `draft_unreviewed`，全部对照结果均属初步观察。

### 失败样本 I1-device-consistency

两次登录都经过受管 VPN 和多因素认证。对照实验只改变第二次登录的设备指纹，两台设备都已登记。

| 案例 | 设备指纹 | 草案标签 | 离线工具 + RAG | 程序状态 |
| --- | --- | --- | --- | --- |
| `TP-8ca01aaecf795` | 一致 | 良性 | 可疑 | `ok` |
| `TP-aa17f81f9b715` | 不同 | 可疑 | 可疑 | `ok` |

该组在 24 条对照案例中始终预测“可疑”。其中 10 条可疑命中，9 条良性被提高风险等级，5 条恶意均未被判为恶意。**恶意类别召回为 0/5**，这些案例仍被标成可疑。四对无关变化都保持一致，只有一对两侧均答对。对照结果说明，单看状态、引用合法性或一致性会遗漏判定错误。

## 2 · 手册检索

[检索集](../python/tracepilot_agent/data/retrieval_eval.json)包含 8 条中文、8 条英文或混合语言的可回答查询，另有 8 条英文域外查询。每个可回答查询预先列出可接受的片段 ID。三个配置共用同一知识库与同一批问题。

| 配置 | Hit@3 | MRR@3 | 域外仍返回片段 |
| --- | ---: | ---: | ---: |
| 原始 BM25，保留零分项 | 14/16 | 0.7812 | 8/8 |
| 过滤非正分 | 14/16 | 0.7812 | 0/8 |
| 再加双语术语扩展和中文主题匹配 | 16/16 | 0.9688 | 0/8 |

Hit@3 统计前三条中至少命中一个可接受片段的查询数。MRR@3 取首个命中排名的倒数，未命中计零，分母为 16。域外误召回以返回任意片段为准，越低越好。原始配置的域外错误主要来自零分占位。检索词表与问题集都很小，尚未用独立留出集验证泛化。另有[中文边界测试](../python/tests/test_retrieval_boundaries.py)，未并入表格。

## 3 · 历史 DeepSeek 运行与重新审计

[归档](../evaluations/historical-2026-11-08.json)记录 2026-11-08 的一次旧版运行，使用同一套 12 条内置案例。模型标识为 `deepseek-chat`，每个模型组每例运行一次。此次整理没有重新调用在线模型。

| 历史组别 | 判定正确 | 可核查的信息 |
| --- | ---: | --- |
| 离线规则基线 | 12/12 | 同批输入的规则对照 |
| 仅告警 | 10/12 | 把 ALT-PY-002 的良性和 ALT-PY-003 的恶意都预测为可疑 |
| 取证工具 | 12/12 | 保留工具调用及返回 |
| 取证工具 + 手册 | 12/12 | 保留检索结果和最终引用 |

**旧版仅告警组存在校验缺陷。** 例如 ALT-PY-001 声称引用 `EV-ALT-PY-001`，但该组根本没有调用工具，可用证据集合为空。旧报告却记录 `evidence_ids_valid=true`。用当前校验逻辑重算后，该组 12/12 均需人工复核，自动通过 0/12，判定正确数仍为 10/12。其他历史组只核对逐例判定与总数，保留当时的检查字段。

公开副本将示例外部域名和地址换成保留值，并替换运行与工具调用编号，保留原始判定、工具关联、延迟与旧版校验字段。`metadata.source_sha256` 记录整理前文件的摘要，仅用于溯源。公开文件可供复算归档中的统计，无法独立证明供应商调用或重建当时的模型版本。一次小样本实验也无法给出稳定的线上准确率。
