# TracePilot · 可回放的安全告警分诊 Agent

TracePilot 帮助安全分析师调查终端异常、账号登录和数据外传告警。Agent 通过只读工具查询日志、账号和资产，检索处置手册，给出恶意、可疑或良性的初判。系统核对报告引用的来源，保存每次调查的证据快照，支持人工复核和 JSON 导出。

`Python` `LangChain` `LangGraph` `FastAPI` `BM25` `SQLite` `Node.js`

**[查看调查示例](#调查示例)** · [快速启动](#快速启动) · [系统架构](#系统架构) · [评测结果](#评测结果) · [接入 Windows 日志](docs/import.md) · [移动端界面](docs/images/mobile.png)

![调查工作台显示告警队列、恶意判定、分析师意见和程序校验结果](docs/images/investigation.png)

*截图展示合成告警的离线调查。无需模型密钥，界面中的风险分和置信度由固定策略生成。也可[接入支持工具调用的在线模型](docs/running.md#手动启动和可选在线模式)。*

## 调查示例

**财务部门的一台电脑上，Word 启动了 PowerShell。这次告警为什么被判为恶意？**

正常的软件部署也可能启动 PowerShell。以合成告警 [`ALT-PY-001`](python/tracepilot_agent/data/benchmark.json) 为例，分析师可以从报告中的编号查到以下记录。

| 调查步骤 | 本次查到的内容 | 报告中的依据 |
| --- | --- | --- |
| 还原进程链 | 01:12:08 UTC，终端日志记录到 Word 启动隐藏的 PowerShell 进程并请求远程脚本 | `EV-PY-001-01` |
| 核对网络连接 | 5 秒后，防火墙记录到同一主机上的 PowerShell 连接 `192.0.2.42:443` | `EV-PY-001-02` |
| 核实目标地址 | 案例中的威胁情报将该地址标为恶意，资产记录显示主机用于预算和付款审批 | `TI-192.0.2.42`、`ASSET-FIN-WS-023` |
| 查阅处置手册 | [终端调查手册](python/tracepilot_agent/knowledge/endpoint-playbook.md#文档投递与进程链)说明怎样核对进程链，[分诊规则](python/tracepilot_agent/knowledge/triage-policy.md#恶意判定)说明哪些证据组合支持恶意判定 | `KB-ENDPOINT-PLAYBOOK-01`、`KB-TRIAGE-POLICY-02` |

**可疑进程链和恶意地址命中共同支持了恶意判定。** 财务终端的业务用途影响风险评分。展开下图中的第一条事件，就能比较进程日志原文和报告摘要。

![展开第一条终端事件，可以同时查看原始日志、结构化快照和该次调查返回的其他证据](docs/images/evidence.png)

## 快速启动

在仓库根目录运行以下命令。推荐 **Python 3.13 和 Node.js 24**。首次安装 Python 依赖需要访问软件包源，Node.js 服务只使用内置模块。

**Windows PowerShell**

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-agent.txt -c constraints-py313.txt
.\.venv\Scripts\python.exe scripts/demo.py
```

**macOS / Linux**

```bash
python3.13 -m venv .venv
.venv/bin/python -m pip install -r requirements-agent.txt -c constraints-py313.txt
.venv/bin/python scripts/demo.py
```

[演示脚本](scripts/demo.py)会启动两个本地服务并自动分配端口。打开终端中 `TracePilot` 后面的网址，保留终端窗口。`API docs` 后面的网址可用于调试接口。按回车键停止服务。

### 验证两次调查互不覆盖

1. 在左侧选择带 **PY** 标记的“终端执行可疑 PowerShell 下载链”，保持离线模式，点击**开始调查**。
2. 在“证据与原始日志回放”里展开两条事件，核对上表中的时间和目标地址。记下这次调查的 `run_id`。
3. 点击**再次调查**。在“调查历史”中打开第一次记录，选择复核结论并填写意见，点击**保存复核**，再点击**导出 JSON**。
4. 按回车停止服务，重新运行上面的最后一条命令。打开第一次记录，比较导出文件和页面中的证据快照、复核意见。

重启后，同一告警下应有两个不同的 `run_id`。**第一次调查保留复核意见，第二次仍显示未复核。** 打开历史记录不会新增调查。演示数据保存在 `.tmp/demo/`，与手动启动服务的数据库分开。

也可以运行[端到端回放测试](scripts/demo_replay.py)自动验证这段流程。如何只跑单次调查或关闭手册检索，见[运行说明](docs/running.md)。

## 系统架构

![浏览器通过 Node.js 访问 FastAPI，Agent 调用工具，程序校验输出并将调查结果写入 SQLite](docs/images/architecture.svg)

选择带 **PY** 标记的告警后，[Node.js 网关](src/server.mjs)把告警编号传给 [FastAPI 服务](python/tracepilot_agent/service.py)。服务加载案例，通过 [LangChain 的 `create_agent`](python/tracepilot_agent/agent.py) 创建 Agent，由 LangGraph 编排工具调用。在线模式由模型选择工具，离线模式按[固定顺序](python/tracepilot_agent/models.py)取证，便于重复测试。

### 三个只读工具

| 工具 | 回答的问题 | 数据范围 |
| --- | --- | --- |
| `search_telemetry` | 这条告警关联了哪些事件？ | 当前告警的事件、时间、原始日志与事件编号 |
| `get_entity_context` | 涉及哪个账号和资产？目标是否命中威胁情报？ | 当前案例中的账号、资产、情报和关联告警 |
| `search_security_knowledge` | 哪条手册规则适用于现场？ | [5 份 Markdown 手册](python/tracepilot_agent/knowledge)中的 21 个片段，按 BM25 排序 |

应用把前两个工具绑定到本次 `alert_id`。即使模型请求其他告警的记录，工具也会拒绝查询。界面分别显示手册检索结果和报告最终引用的片段，方便分析师检查模型取舍。[工具实现](python/tracepilot_agent/tools.py) · [检索实现](python/tracepilot_agent/rag.py)

### 如何处理一份有问题的报告

- **引用了没查到的事件。** 程序核对[工具调用和返回记录](python/tracepilot_agent/tool_context.py)，只有本次成功查询返回的编号才可引用。即使成功查到账号信息，报告也不能据此引用尚未查到的日志。
- **手册里找不到答案。** 检索工具返回空列表时，报告必须说明知识缺口。此时引用手册编号会触发校验错误。
- **查到了编号，却引用了其他领域的手册。** 系统会标出专用手册和告警领域的冲突。通用政策和同领域片段仍需人工判断是否支持结论。
- **良性结论与日志冲突。** 程序用 [Pydantic](python/tracepilot_agent/schemas.py) 解析报告，再[核对结构化事实](python/tracepilot_agent/facts.py)。例如，报告将数据传输判为“正常备份”，但日志显示数据防泄漏（DLP）规则命中了敏感内容，程序就会标记冲突。

如果报告可以解析，但存在上述问题，系统最多要求模型修正一次。问题仍在时，系统保留判定，将状态标记为 `needs_review`，交给分析师复核。原始日志中的明确反证，如 `signed=false` 或 `sensitive_content=true`，可以阻止良性判定。原始日志中的正向描述无法替代缺失的结构化证据。

系统分别记录**分诊结论**（`verdict`）和**运行状态**（`status`）。例如，`malicious` 表示判定为恶意，`ok` 只表示程序检查通过。分析师仍需判断证据是否足以支持结论。

### 为什么按调查编号保存

同一告警可以调查多次。如果只按 `alert_id` 保存一份最新报告，分析师就很难说明上次复核时看到了什么。[SQLite 存储层](python/tracepilot_agent/store.py)为每次调查分配独立的 `run_id`，将复核意见关联到该次运行。[回放接口](python/tracepilot_agent/replay.py)读取当时保存的工具返回，不重新调用模型。旧记录缺少快照时，页面会明确提示缺失。

[查看接口与源码索引](docs/architecture.md) · [查看回放测试](python/tests/test_replay.py)

## 评测结果

### 同一批告警，增加取证和手册检索后发生了什么？

2026 年 12 月 25 日，在 [`9e4b46b`](https://github.com/saleckpeter/TracePilot/tree/9e4b46b1991217f2a4508c9ea7285c2cd1543f49) 上，使用 `deepseek-flash` 对 12 对合成告警各跑一轮。三组使用同一批 24 条输入，按构造者提供的**草案标签**统计一致数。

| 模型能看到的信息 | 与草案一致 | 每对两条都一致 | 模型请求 |
| --- | ---: | ---: | ---: |
| 仅告警 | 12/24 | 2/12 | 24 |
| 告警、事件和实体上下文 | 21/24 | 10/12 | 48 |
| 以上证据加手册检索 | 24/24 | 12/12 | 54 |

手册组多判对的 3 条都来自身份告警，其中两条属于同一对。**24/24 只描述这次单轮实验。** 这些样本参与过开发，标签没有经过独立盲审，不能外推生产准确率。这份历史记录早于当前的证据冲突和引用领域检查。

共 126 次请求，195,245 个 Token，按实验当时的费率估算约 0.46921 元。可用 [逐条记录](evaluations/deepseek-2026-12-25.json) 和 [离线复算脚本](scripts/verify_deepseek_archive.py) 核对结果、用量与估算费用。[复现实验与标注要求](docs/experiments.md)

### 分类正确的报告，证据也可靠吗？

在 [2026 年 11 月的 DeepSeek 实验](evaluations/historical-2026-11-08.json)中，只读告警文本的模型正确识别了开头的恶意案例，却给出一个未经查询的编号 `EV-ALT-PY-001`。这个实验组没有调用任何工具，可引用的证据集合为空，旧版程序却接受了这条引用。

用当前校验规则复查该组的 12 份归档报告，**10 份分类正确，12 份都引用了无效证据，全部需要人工复核**。这次复查沿用旧版输出，没有重新调用模型。[复核方法](docs/evaluation.md) · [回归测试](python/tests/test_alert_only_audit.py)

### RAG 检索何时应该返回空结果？

原始 BM25 会用零分片段补齐前三名。测试问题 `OOD-01` 询问面包发酵时间和烤箱温度，检索器却返回了三段数据传输手册。过滤非正分后，该问题返回空列表。

另一个英文查询 `EN-04` 描述的是经批准、带签名的部署脚本。过滤后仍查不到相关内容。加入双语术语扩展和中文主题词匹配后，[终端手册中的对应段落](python/tracepilot_agent/knowledge/endpoint-playbook.md#近似正常活动)排到了第一位。

| 检索配置 | 前三名命中的问题数（Hit@3） | 错误返回片段的库外问题数 |
| --- | ---: | ---: |
| 原始 BM25 | 14/16 | 8/8 |
| 过滤非正分 | 14/16 | 0/8 |
| 再加双语术语扩展和中文主题词匹配 | 16/16 | 0/8 |

每个问题只计一次。命中表示前三个片段中至少有一个符合预先标注的答案。结果来自[这组小型检索测试](python/tracepilot_agent/data/retrieval_eval.json)，尚未用独立留出集验证。

### 改变一条关键事实，判定会变吗？

离线回归包含 12 条带预填信号的内置告警，以及 12 对不含预填信号的对照告警。每对只改变一个结构化事实。例如，在一组跨地区登录案例中，两次登录都经过受管 VPN 和多因素认证。仅改变第二次登录的设备指纹，草案标签就从良性变为可疑。离线工具组对两条告警都给出了“可疑”的结论。

| 离线策略 | 内置样本判对 | 对照样本判对 | 一对中两条都判对 |
| --- | ---: | ---: | ---: |
| Python 规则基线 | 12/12 | 10/24 | 1/12 |
| 仅看告警严重度 | 4/12 | 12/24 | 2/12 |
| 调用取证工具 | 12/12 | 10/24 | 1/12 |
| 调用取证工具并检索手册 | 12/12 | 10/24 | 1/12 |

**两个离线工具组对 24 条对照告警的判定一律为可疑。** 按草案标签计算，5 条恶意告警中没有一条被识别为恶意。规则基线与两个工具组共用判定逻辑，对照标签仍待独立复核。这些合成案例可用于回归测试，不能据此推断在线模型的准确率或 RAG 对分诊的收益。

[逐条结果](evaluations/offline.json) · [对照样本](python/tracepilot_agent/data/contrastive_pairs) · [实验设计与失败案例](docs/evaluation.md)

## 接入 Windows 实验日志

在 [Splunk Attack Data 导入示例](docs/import.md)中，转换脚本从 1,059 条 Windows 日志中筛选出同一服务的 3 条事件，组成一个可通过 FastAPI 导入的案例。

这次历史调查保留了 3 份事件快照。旧版接受了一条讲账号响应的手册引用，无法直接解释服务变更。当前版本会对专用手册的领域错配发起一次纠错，未修正的报告进入人工复核。领域一致时，分析师仍要核实手册内容是否支持结论。

该案例缺少独立标注，仅用于验证日志转换、接口导入和回放。仓库提供[转换脚本](scripts/prepare_attack_data.py)和[解析测试](python/tests/test_attack_data.py)，原始日志与导入结果保留在本地。

## 测试与复现

在仓库根目录执行。以下 `python` 指虚拟环境解释器。Windows 可替换为 `.\.venv\Scripts\python.exe`，macOS / Linux 可替换为 `.venv/bin/python`。

```bash
python -m pytest
node --test
python scripts/build_contrastive_pairs.py --check
python scripts/verify_results.py
python scripts/verify_deepseek_archive.py
python scripts/run_boundary_diagnostics.py --all
python scripts/demo_replay.py
```

[持续集成](.github/workflows/ci.yml)覆盖 [Python 测试](python/tests)、[Node.js 测试](tests)、对照样本一致性、[离线快照](scripts/verify_results.py)、历史实验复算、[边界诊断](evaluations/diagnostics/boundary-diagnostics.json)和双服务回放。另可运行[中断恢复与用量核对演练](docs/experiments.md)，无需模型密钥。

## 使用边界

TracePilot 是本地单用户原型。它读取内置或导入的案例，没有接入实时告警平台，也不会自动封禁账号、隔离主机或关闭告警。服务未提供登录和租户隔离，请仅在可信本机环境使用。

在线模式会将告警和工具返回发送给所配置的模型服务商。请使用获准发送并已脱敏的数据，将密钥、数据库、导出的日志和复核意见留在本地。
