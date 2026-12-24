# 从告警到证据回放

[项目首页](../README.md) · [运行方式](running.md) · [评测](evaluation.md)

![Python 调查链路与人工复核](images/architecture.svg)

## 跟踪 ALT-PY-001

| 步骤 | 数据如何流动 | 源码入口 |
| --- | --- | --- |
| 发起调查 | 浏览器选择 PY 告警。Node 将 `POST /api/investigate` 的 `alertId` 映射成 `POST /v1/triage` 的 `alert_id` | [界面](../public/app.js) · [Node 路由](../src/server.mjs) |
| 加载案例 | 服务从内置数据或 SQLite 导入记录查找同一告警的事件和上下文 | [服务](../python/tracepilot_agent/service.py) · [仓储](../python/tracepilot_agent/repository.py) |
| 编排取证 | LangChain 的 `create_agent` 通过 LangGraph 执行工具调用。离线模型按固定顺序取证，在线模型自行选择工具 | [Agent](../python/tracepilot_agent/agent.py) · [模型适配](../python/tracepilot_agent/models.py) |
| 解析与校验 | 将工具返回绑定到对应调用，解析结构化输出，验证证据与知识引用，检查良性结论是否与日志相容 | [调用匹配](../python/tracepilot_agent/tool_context.py) · [数据模型](../python/tracepilot_agent/schemas.py) · [事实核查](../python/tracepilot_agent/facts.py) |
| 保存并回放 | 每次调查写入独立的 `run_id`。回放根据保存的工具消息构造可展开的快照，不使用当前案例补写历史 | [SQLite](../python/tracepilot_agent/store.py) · [回放](../python/tracepilot_agent/replay.py) |

Node 另有四条独立的[规则演示案例](../src/data.mjs)，由 [JavaScript 规则引擎](../src/agent.mjs)处理，使用 JSON 存储。评测表中的规则基线由 Python 实现，两者的样本和执行路径不同。

## 工具返回能证明什么

- `search_telemetry` 读取当前告警关联的事件。示例中 `EV-PY-001-01` 记录进程链，`EV-PY-001-02` 记录外联。数据来自案例包，未接入实时 SIEM。
- `get_entity_context` 提供已知资产、账号、威胁情报等上下文。前两类工具限制在当前 `alert_id`，避免跨案例取证。
- `search_security_knowledge` 在五份 Markdown 手册的 21 个片段中检索。默认使用 BM25、双语术语扩展、非正分过滤和中文主题词检查。无命中时报告需要披露知识缺口。

[工具定义](../python/tracepilot_agent/tools.py) · [检索实现](../python/tracepilot_agent/rag.py) · [手册原文](../python/tracepilot_agent/knowledge)

程序检查调用 ID、工具名、告警归属和返回内容。成功返回的证据和手册片段形成当次允许引用的 ID 集合。模型引用了确实出现过的片段，仍然可能误解它的含义。[Windows 服务案例](import.md)展示了这种情况。

## 运行状态和业务判定分开保存

`verdict` 表示恶意、可疑或良性。`status` 记录程序是否顺利完成调查。

| 状态 | 含义 |
| --- | --- |
| `ok` | 输出通过已实现的检查，仍有判错的可能 |
| `needs_review` | 输出可解析，存在缺少必需工具、引用无效、良性判定与证据冲突等问题 |
| `validation_failed` | 无法取得符合结构要求的输出 |
| `execution_failed` | 调查执行失败，例如超时 |

工具调查中，程序对可解析但违反契约的回答最多尝试一次修正。调用次数检查、图递归限制和超时各自生效。超时返回不能保证撤销已发出的模型请求。

## 复核和回放接口

| 接口 | 行为 |
| --- | --- |
| `POST /v1/cases/import` | 导入一个案例。重复告警 ID 返回 409。相同事件 ID 与内容会去重，内容冲突或 ID 为空时返回 422 |
| `GET /v1/alerts/{alert_id}/runs` | 列出该告警的调查历史 |
| `GET /v1/runs/{run_id}` | 读取一次调查的快照、检索命中、实际引用和复核记录 |
| `POST /v1/runs/{run_id}/disposition` | 保存该次调查的最新人工意见，重复提交会覆盖之前的意见 |

调查记录可以回放，复核意见尚未保存完整的修改历史。SQLite 文件和导出的 JSON 可能包含原始事件、用户名及分析师备注。演示只面向可信本机环境。

[同 ID 冲突测试](../python/tests/test_event_identity.py) · [证据回放测试](../python/tests/test_replay.py) · [端到端验证脚本](../scripts/demo_replay.py)
