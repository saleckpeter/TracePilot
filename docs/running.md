# 安装与运行

[返回首页](../README.md) · [架构](architecture.md) · [评测](evaluation.md)

## 运行环境

项目声明 Python ≥ 3.11、Node.js ≥ 20。本次在 Windows、Python 3.13.7 与 Node.js 24.16.0 上验证。建议先按[快速启动](../README.md#快速启动)在仓库根目录创建虚拟环境。

[依赖范围](../requirements-agent.txt)列出应用与测试所需的直接依赖。[约束文件](../constraints-py313.txt)记录本次 Python 3.13 本地安装的版本。其他解释器或平台如遇版本不可用，可单独安装 `requirements-agent.txt`，再运行测试和评测核对差异。Node 端无需 `npm install`。

下文的 `python` 均指虚拟环境解释器。可以在 PowerShell 中用 `.\.venv\Scripts\python.exe`，在类 Unix 终端中用 `.venv/bin/python`，无需修改系统执行策略。

## 三种入口

| 用途 | 命令 | 数据 |
| --- | --- | --- |
| 同时启动离线界面和 API | `python scripts/demo.py` | `.tmp/demo/`，重启可读 |
| 单次离线调查 | `python scripts/tracepilot.py triage --alert-id ALT-PY-001 --provider offline` | 从内置样本读取，输出 JSON |
| 只体验 Node 规则案例 | `node src/server.mjs` | 默认 `data/cases.json`，访问 http://127.0.0.1:3000 |

单条调查可加 `--no-rag`。用 `python scripts/tracepilot.py search "异地登录 VPN"` 查看手册片段。命令行的单次调查不读取 API 曾导入 SQLite 的案例。

`python scripts/demo.py --check` 会在检查两个服务后自动退出。交互模式需要保持终端打开。服务未启动时，先检查 `node --version` 和 `python -m pip check`，再查看 `.tmp/demo/uvicorn.log` 与 `.tmp/demo/node.log`。

Windows 还提供 [CLI 脚本](../run_python_agent.cmd)和 [API 启动脚本](../run_python_agent_api.cmd)。两者优先使用根目录的 .venv。

## 手动启动和可选在线模式

需要固定端口或自行配置模型时，用两个终端在项目根目录分别启动服务。

```bash
python -m uvicorn tracepilot_agent.service:app --app-dir python --host 127.0.0.1 --port 8001
```

```bash
node src/server.mjs
```

访问 [工作台](http://127.0.0.1:3000) 和 [FastAPI 文档](http://127.0.0.1:8001/docs)。手动启动时，Python 默认保存到 `data/tracepilot.db`。它与演示脚本隔离。若只看见四个规则案例，请检查 Python 服务和 Node 的 `TRACEPILOT_PYTHON_URL`。

如需启用支持工具调用的 OpenAI 兼容模型，可将 [配置模板](../.env.example)复制为根目录的 `.env`，填写 `TRACEPILOT_MODEL`、`TRACEPILOT_API_KEY` 和供应商要求的 `TRACEPILOT_BASE_URL`。环境变量优先于文件。重启手动启动的 Python 服务，在 PY 告警页面显式选择真实模型模式。保留默认 `offline` 可避免未指定模式的请求自动使用在线模型。

在线调用可能产生费用，并将告警、工具返回和相关文本发给配置的服务商。仅使用获准发送的数据。密钥、日志、数据库和调查导出文件均应保留在本地。

## 常见现象

- **重启后历史为空**　先确认启动方式和数据库路径。网页的“重置规则案例”只清除 Node 规则案例。
- **证据编号显示缺失**　历史工具返回不完整时，系统会保留缺口。不要拿当前日志替代当时的快照。
- **结果为 `ok`，但恶意告警仍提示存在反对良性判定的证据**　该提示说明证据反对放行，与判定恶意相容。`ok` 只表示当前输出通过程序校验。
