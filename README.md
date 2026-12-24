# TracePilot · 可回放的安全告警分诊助手

**这条告警为什么被判为恶意？** TracePilot 把分诊结论、原始日志和处置手册放在一起，让分析师能沿着引用逐条核对。

Agent 调用工具取证，程序检查引用，分析师记录复核意见。即使服务已经重启，仍能打开当时的证据快照并导出报告。默认在本地运行，无需模型密钥。

[快速启动](#快速启动) · [架构与源码](docs/architecture.md) · [评测与失败案例](docs/evaluation.md) · [接入实验日志](docs/import.md) · [移动端截图](docs/images/mobile.png)

![离线调查页面，展示告警队列、模型初判、人工复核记录和契约校验](docs/images/investigation.png)

*截图来自本地合成案例 ALT-PY-001。风险分和置信度由离线策略生成，未经概率校准。*

## 快速启动

在仓库根目录执行。建议使用 **Python 3.13 和 Node.js 24**，Node 端只依赖内置模块。首次安装 Python 依赖需要可用的软件包源。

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

打开终端中 `TracePilot` 后面的本机地址。脚本自动分配两个端口，按回车停止。再次启动会保留 `.tmp/demo/` 下的调查历史。演示脚本会清空子进程的模型配置。其他启动方式和可选在线模式见[运行说明](docs/running.md)。

### 亲手复核一次调查

1. 打开第一条带 **PY** 标记的告警“终端执行可疑 PowerShell 下载链”，保持离线模式，点击调查。
2. 展开 `EV-PY-001-01` 查看进程链，再核对 `EV-PY-001-02` 中的防火墙外联事件。两条记录相隔 5 秒。
3. 再次调查同一条告警。在“调查历史”中打开第一次运行，保存复核意见，导出 JSON。
4. 重启后打开第一次运行。核对导出文件的 `run_id`、证据快照和复核意见，第二次运行应保持未复核。

![展开 EV-PY-001-01，查看该次调查保存的 EDR 事件与原始日志](docs/images/evidence.png)

## 一次调查如何完成

![从浏览器和 Node.js 到 FastAPI、LangChain、工具、程序校验与 SQLite 回放的架构图](docs/images/architecture.svg)

- **证据来源可查**　工具只读取当前案例的事件和上下文。手册采用 BM25 检索，界面分别展示检索结果与报告实际引用。
- **失败有记录**　程序验证输出结构、工具返回、证据编号与良性判定前提。契约问题修正后依然存在时，报告进入 `needs_review`。
- **回放保留现场**　SQLite 按 `run_id` 保存运行结果。旧记录没有快照时会提示缺失，打开历史不会重新调用模型。

## 评测结果

**在 12 条内置样本上，离线 Agent 全部答对。在另一组没有预填信号的 24 条样本上，它全部判为“可疑”。** 这组差异揭示了当前策略对结构化信号的依赖。两组样本不同，无法把差值归因于某一项改动。

| 离线评测 | Python 规则基线 | 仅告警 | 工具 | 工具 + RAG |
| --- | ---: | ---: | ---: | ---: |
| 内置样本，判定正确 | 12/12 | 4/12 | 12/12 | 12/12 |
| 对照样本，判定正确 | 10/24 | 12/24 | 10/24 | 10/24 |
| 对照样本，每对均答对 | 1/12 | 2/12 | 1/12 | 1/12 |

两组均为合成数据，对照标签尚未独立复核。离线工具组和规则基线共用决策逻辑。这些数字可用于回归测试，无法证明真实模型或生产环境的效果。

独立检索实验中，原始 BM25 在 16 条可回答问题上命中 14 条，加入过滤与术语扩展后命中 16 条。另有一次历史 DeepSeek 实验，按现行规则复核，**仅告警组判对 10/12，但 12 条都引用了不可用的证据 ID**。

[查看评测方法与失败样本](docs/evaluation.md) · [离线逐条结果](evaluations/offline.json) · [历史运行归档](evaluations/historical-2026-11-08.json)

## 测试与复现

以下命令中的 `python` 指安装依赖的虚拟环境解释器。Windows 可将它换成 `.\.venv\Scripts\python.exe`，macOS / Linux 可换成 `.venv/bin/python`。

```bash
python -m pytest
node --test
python scripts/build_contrastive_pairs.py --check
python scripts/verify_results.py
python scripts/demo_replay.py
```

`verify_results.py` 离线重跑分诊和检索，校对逐条结果并复核历史记录。`demo_replay.py` 启动两个真实服务，验证两次调查、复核、重启、回放和导出。[持续集成配置](.github/workflows/ci.yml)使用同一组检查。

## 使用边界

这是面向本地实验的单用户原型。它不执行封禁、隔离或自动关单。工具确认某个 ID 确实出现过，证据是否足以支持结论仍需人工判断。服务未提供登录和租户隔离，请保持本机访问，使用合成或已获授权并脱敏的数据。
