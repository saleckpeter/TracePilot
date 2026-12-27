const state = {
  alerts: [],
  cases: new Map(),
  pythonRuns: new Map(),
  viewedRuns: new Map(),
  runHistory: new Map(),
  historyRequests: new Map(),
  pendingReplay: null,
  savingReview: false,
  activeId: null,
  filter: "all",
  search: "",
  isInvestigating: false,
  pythonOnline: false,
  pythonProvider: "offline"
};

const severityLabels = {
  critical: "严重",
  high: "高",
  medium: "中",
  low: "低"
};

const verdictMeta = {
  malicious: {
    label: "确认为恶意活动",
    short: "恶意",
    className: "danger",
    icon: "!"
  },
  suspicious: {
    label: "证据不足，建议升级",
    short: "可疑",
    className: "warning",
    icon: "?"
  },
  benign: {
    label: "判定为误报",
    short: "误报",
    className: "safe",
    icon: "✓"
  }
};

const investigationStages = [
  "正在固定告警时间窗口…",
  "检索终端与身份日志…",
  "还原进程与通信上下文…",
  "关联资产、账号和威胁情报…",
  "生成证据链与处置建议…"
];

const alertList = document.querySelector("#alertList");
const detailPanel = document.querySelector("#detailPanel");
const searchInput = document.querySelector("#searchInput");
const filterRow = document.querySelector("#filterRow");
const toast = document.querySelector("#toast");

function escapeHtml(value = "") {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function displayedPythonRun(alertId) {
  return state.viewedRuns.get(alertId) ?? state.pythonRuns.get(alertId) ?? null;
}

function hasUsableOutput(run) {
  return Boolean(run.output) && !["validation_failed", "execution_failed"].includes(run.status);
}

function queueResult(alert) {
  let value = alert.verdict;
  if (alert.engine === "python") {
    const latest = state.pythonRuns.get(alert.id) ?? state.runHistory.get(alert.id)?.[0];
    if (latest?.status === "needs_review") {
      return '<span class="status-pill needs_review">待人工复核</span>';
    }
    if (latest && (latest.status !== "ok" || !(latest.verdict ?? latest.output?.verdict))) {
      return '<span class="status-pill execution_failed">未校验</span>';
    }
    if (!latest && alert.investigated) return '<span class="not-run">有调查记录</span>';
    value = latest?.verdict ?? latest?.output?.verdict;
  }
  const verdict = verdictMeta[value];
  return verdict
    ? `<span class="mini-verdict ${verdict.className}">${verdict.icon} ${verdict.short}</span>`
    : '<span class="not-run">未调查</span>';
}

function formatTime(timestamp, includeDate = false) {
  if (!timestamp) return "—";
  const options = includeDate
    ? {
        timeZone: "Asia/Shanghai",
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit"
      }
    : {
        timeZone: "Asia/Shanghai",
        hour: "2-digit",
        minute: "2-digit"
      };
  return new Intl.DateTimeFormat("zh-CN", options).format(new Date(timestamp));
}

function showToast(message, kind = "info") {
  toast.textContent = message;
  toast.className = `toast visible ${kind}`;
  clearTimeout(showToast.timer);
  showToast.timer = setTimeout(() => {
    toast.className = "toast";
  }, 2600);
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: {
      "content-type": "application/json",
      ...(options.headers ?? {})
    }
  });
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error ?? "请求失败");
  return payload;
}

function mapPythonAlert(item) {
  return {
    id: item.alert_id,
    engine: "python",
    title: item.title,
    description: `Python LangChain Agent · ${item.has_ground_truth ? "标注告警" : "未标注告警"}（${item.kind}）`,
    severity: item.severity,
    source: item.source,
    rule: item.rule,
    tags: ["LangChain", "RAG", item.has_ground_truth ? "标注集" : "未标注"],
    entity: item.entity,
    createdAt: null,
    investigated: item.run_count > 0,
    verdict: null,
    riskScore: null,
    runCount: item.run_count
  };
}

async function loadAlerts() {
  const [alertPayload, casePayload, pythonPayload] = await Promise.all([
    api("/api/alerts"),
    api("/api/cases"),
    api("/api/python/alerts").catch(() => ({}))
  ]);
  state.pythonOnline = Array.isArray(pythonPayload.alerts);
  state.alerts = [
    ...(pythonPayload.alerts ?? []).map(mapPythonAlert),
    ...alertPayload.alerts.map((alert) => ({ ...alert, engine: "rules" }))
  ];
  state.cases = new Map(
    casePayload.cases.map((investigation) => [
      investigation.alertId,
      investigation
    ])
  );

  const requestedId = new URLSearchParams(window.location.search).get("alert");
  const requestedAlert = state.alerts.find((item) => item.id === requestedId);
  if (!state.activeId || !state.alerts.some((item) => item.id === state.activeId)) {
    state.activeId =
      requestedAlert?.id ??
      state.alerts.find((item) => item.engine === "python")?.id ??
      state.alerts.find((item) => item.severity === "critical")?.id ??
      state.alerts[0]?.id;
  }
  renderQueue();
  renderDetail();

  const initialActiveAlert = state.alerts.find((item) => item.id === state.activeId);
  if (
    initialActiveAlert?.engine === "python" &&
    !state.runHistory.has(initialActiveAlert.id)
  ) {
    await loadRunHistory(initialActiveAlert.id);
    if (state.activeId === initialActiveAlert.id) renderDetail();
  }

  const shouldAutoRun =
    new URLSearchParams(window.location.search).get("autorun") === "1";
  const activeAlert = state.alerts.find((item) => item.id === state.activeId);
  const alreadyRun =
    activeAlert?.engine === "python"
      ? state.pythonRuns.has(activeAlert.id)
      : state.cases.has(activeAlert?.id);
  if (shouldAutoRun && activeAlert && !alreadyRun) {
    await investigate(activeAlert.id);
  }
}

function updateMetrics() {
  const pending = state.alerts.filter((alert) => !alert.investigated).length;
  const done = state.alerts.filter((alert) => alert.investigated).length;
  const highRisk = state.alerts.filter(
    (alert) =>
      alert.severity === "critical" ||
      alert.severity === "high" ||
      alert.verdict === "malicious"
  ).length;

  document.querySelector("#pendingCount").textContent = pending;
  document.querySelector("#highRiskCount").textContent = highRisk;
  document.querySelector("#doneCount").textContent = done;
}

function matchesFilters(alert) {
  const query = state.search.trim().toLowerCase();
  const searchable = [
    alert.id,
    alert.title,
    alert.rule,
    alert.entity.user,
    alert.entity.host,
    alert.entity.ip,
    ...alert.tags
  ]
    .join(" ")
    .toLowerCase();
  const matchesSearch = !query || searchable.includes(query);
  const matchesStatus =
    state.filter === "all" ||
    (state.filter === "pending" && !alert.investigated) ||
    (state.filter === "done" && alert.investigated);
  return matchesSearch && matchesStatus;
}

function renderQueue() {
  updateMetrics();
  const filtered = state.alerts.filter(matchesFilters);

  if (filtered.length === 0) {
    alertList.innerHTML = `
      <div class="empty-list">
        <span>◇</span>
        <strong>没有匹配的告警</strong>
        <small>换一个关键词或筛选条件试试</small>
      </div>
    `;
    return;
  }

  alertList.innerHTML = filtered
    .map((alert) => {
      return `
        <button
          class="alert-card ${alert.id === state.activeId ? "active" : ""}"
          data-alert-id="${escapeHtml(alert.id)}"
          type="button"
        >
          <span class="severity-rail ${escapeHtml(alert.severity)}"></span>
          <span class="alert-card-top">
            <span class="alert-source">${escapeHtml(alert.source)}</span>
            ${alert.engine === "python" ? `<span class="engine-badge">PY</span>` : ""}
            <span class="alert-time">${formatTime(alert.createdAt)}</span>
          </span>
          <strong>${escapeHtml(alert.title)}</strong>
          <span class="alert-entity">
            <span>${escapeHtml(alert.entity.user)}</span>
            <i>·</i>
            <span>${escapeHtml(alert.entity.host)}</span>
          </span>
          <span class="alert-card-bottom">
            <span class="severity-label ${escapeHtml(alert.severity)}">
              ${severityLabels[alert.severity]}
            </span>
            ${queueResult(alert)}
          </span>
        </button>
      `;
    })
    .join("");
}

function entityCard(label, value, icon) {
  return `
    <div class="entity-card">
      <span class="entity-icon">${icon}</span>
      <span>
        <small>${label}</small>
        <strong>${escapeHtml(value)}</strong>
      </span>
    </div>
  `;
}

function initialDetail(alert) {
  return `
    <div class="detail-scroll">
      <div class="detail-head">
        <div>
          <div class="breadcrumb">
            <span>调查队列</span>
            <span>/</span>
            <span>${escapeHtml(alert.id)}</span>
          </div>
          <div class="title-row">
            <span class="severity-pill ${escapeHtml(alert.severity)}">
              ${severityLabels[alert.severity]}风险
            </span>
            <span class="outline-pill">${escapeHtml(alert.source)}</span>
          </div>
          <h2>${escapeHtml(alert.title)}</h2>
          <p class="lead">${escapeHtml(alert.description)}</p>
        </div>
        <div class="received-time">
          <small>告警时间</small>
          <strong>${formatTime(alert.createdAt, true)}</strong>
          <span>Asia/Shanghai</span>
        </div>
      </div>

      <div class="entity-grid">
        ${entityCard("账号", alert.entity.user, "U")}
        ${entityCard("主机", alert.entity.host, "H")}
        ${entityCard("来源地址", alert.entity.ip, "IP")}
        ${entityCard("检测规则", alert.rule, "R")}
      </div>

      <section class="context-banner">
        <div class="context-banner-icon">◎</div>
        <div>
          <span>业务上下文</span>
          <p>${escapeHtml(alert.businessContext)}</p>
        </div>
        <div class="tag-row">
          ${alert.tags.map((tag) => `<span>${escapeHtml(tag)}</span>`).join("")}
        </div>
      </section>

      <div class="preflight-grid">
        <section class="panel agent-brief">
          <div class="panel-kicker">AGENT PLAN</div>
          <h3>收到，我会先回答四个问题</h3>
          <div class="question-list">
            <div><span>01</span><p>告警涉及的账号、主机和网络对象是否真实可信？</p></div>
            <div><span>02</span><p>时间窗口内有哪些行为可以直接支持或否定攻击假设？</p></div>
            <div><span>03</span><p>资产、账号和威胁情报会如何改变事件影响？</p></div>
            <div><span>04</span><p>下一步应关闭、升级还是立即进入应急响应？</p></div>
          </div>
          <div class="tool-strip">
            <span>日志检索</span>
            <i>→</i>
            <span>进程树</span>
            <i>→</i>
            <span>情报查询</span>
            <i>→</i>
            <span>资产关联</span>
            <i>→</i>
            <span>证据裁决</span>
          </div>
        </section>

        <aside class="panel launch-card">
          <div class="agent-orb">
            <span></span>
            <span></span>
            <span></span>
          </div>
          <p class="panel-kicker">READY TO INVESTIGATE</p>
          <h3>启动自动调查</h3>
          <p>Agent 将按只读策略调用遥测工具，所有结论都附带可追溯证据。</p>
          <button class="button button-primary investigate" type="button" data-alert-id="${escapeHtml(alert.id)}">
            <span>开始调查</span>
            <svg viewBox="0 0 20 20" fill="none" aria-hidden="true">
              <path d="M4 10h11M11 6l4 4-4 4" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
            </svg>
          </button>
          <small class="safety-note"><span></span>只读调查 · 高风险动作需人工批准</small>
        </aside>
      </div>

      <section class="raw-alert panel">
        <div>
          <span class="panel-kicker">RAW SIGNAL</span>
          <h3>原始检测规则</h3>
        </div>
        <code>${escapeHtml(alert.rule)}</code>
      </section>
    </div>
  `;
}

function loadingDetail(alert, stage) {
  return `
    <div class="detail-scroll">
      <div class="investigation-loading">
        <div class="scan-visual">
          <div class="scan-ring ring-a"></div>
          <div class="scan-ring ring-b"></div>
          <div class="scan-core">${escapeHtml(alert.entity.host.slice(0, 2))}</div>
          <span class="scan-line"></span>
        </div>
        <p class="panel-kicker">AUTONOMOUS INVESTIGATION</p>
        <h2>正在调查 ${escapeHtml(alert.id)}</h2>
        <p id="loadingStage">${escapeHtml(stage)}</p>
        <div class="loading-progress"><span id="loadingProgress"></span></div>
        <div class="loading-facts">
          <span>时间窗口<strong>±30 min</strong></span>
          <span>数据源<strong>4 类遥测</strong></span>
          <span>执行策略<strong>只读</strong></span>
        </div>
      </div>
    </div>
  `;
}

function verdictBanner(report, pending = false) {
  const meta = pending
    ? { className: "warning", icon: "?", label: "结论待人工复核" }
    : verdictMeta[report.verdict];
  const scoreStyle =
    report.verdict === "benign"
      ? `--score: ${Math.max(4, report.riskScore)}%`
      : `--score: ${report.riskScore}%`;
  return `
    <section class="verdict-banner ${meta.className}">
      <div class="verdict-main">
        <div class="verdict-symbol">${meta.icon}</div>
        <div>
          <span>${pending ? "模型初判 · " + verdictMeta[report.verdict].short : "AGENT VERDICT"}</span>
          <h2>${meta.label}</h2>
          <p>${escapeHtml(report.summary)}</p>
        </div>
      </div>
      <div class="score-block">
        <div class="score-ring" style="${scoreStyle}">
          <div>
            <strong>${report.riskScore}</strong>
            <span>/ 100</span>
          </div>
        </div>
        <div class="score-caption">
          <strong>风险评分</strong>
          <span>置信度 ${Math.round(report.confidence * 100)}%</span>
        </div>
      </div>
    </section>
  `;
}

function riskBreakdownPanel(report) {
  const breakdown = report.riskBreakdown;
  if (!breakdown) return "";

  const maxWeight = Math.max(
    ...breakdown.factors.map((factor) => Math.abs(factor.weight)),
    1
  );

  return `
    <section class="panel risk-breakdown-panel">
      <div class="panel-heading">
        <div>
          <span class="panel-kicker">RISK EXPLAINED</span>
          <h3>风险评分明细</h3>
        </div>
        <span class="panel-tag">
          原始 ${breakdown.rawScore} → 封顶 ${breakdown.cappedScore}
        </span>
      </div>
      <div class="risk-factor-list">
        ${breakdown.factors
          .map(
            (factor) => `
              <div class="risk-factor">
                <div class="risk-factor-copy">
                  <strong>${escapeHtml(factor.label)}</strong>
                  <code>${escapeHtml(factor.signal)}</code>
                </div>
                <div class="risk-factor-bar ${factor.weight >= 0 ? "add" : "reduce"}">
                  <span style="width: ${(Math.abs(factor.weight) / maxWeight) * 100}%"></span>
                </div>
                <b class="${factor.weight >= 0 ? "positive" : "negative"}">
                  ${factor.weight >= 0 ? "+" : ""}${factor.weight}
                </b>
              </div>
            `
          )
          .join("")}
      </div>
    </section>
  `;
}

function analystReviewPanel(report) {
  const review = report.analystReview;
  const decisions = [
    {
      value: "confirm_agent",
      title: "确认 Agent 结论",
      detail: "同意当前判定并进入建议的处置流程"
    },
    {
      value: "mark_benign",
      title: "改判误报",
      detail: "认为上下文足以证明活动正常"
    },
    {
      value: "escalate",
      title: "升级应急",
      detail: "需要更多人员或更高权限介入"
    }
  ];

  return `
    <section class="panel analyst-review-panel">
      <div class="panel-heading">
        <div>
          <span class="panel-kicker">HUMAN REVIEW</span>
          <h3>分析师复核</h3>
        </div>
        <span class="panel-tag">
          ${review ? "已记录复核" : "等待人工决定"}
        </span>
      </div>

      <div class="review-choice-grid">
        ${decisions
          .map(
            (decision) => `
              <button
                class="review-choice ${review?.decision === decision.value ? "selected" : ""}"
                type="button"
                data-review-decision="${decision.value}"
                aria-pressed="${review?.decision === decision.value}"
              >
                <strong>${decision.title}</strong>
                <small>${decision.detail}</small>
              </button>
            `
          )
          .join("")}
      </div>

      <label class="review-note">
        <span>复核依据</span>
        <textarea
          id="reviewNote"
          maxlength="2000"
          placeholder="记录关键证据、业务确认结果或升级原因…"
        >${escapeHtml(review?.note ?? "")}</textarea>
      </label>

      <div class="review-footer">
        <span>复核人：analyst-01</span>
        ${
          review
            ? `<small>上次复核：${formatTime(review.reviewedAt, true)}</small>`
            : `<small>高风险操作仍不会自动执行</small>`
        }
        <button class="button button-primary save-review" type="button">
          保存复核
        </button>
      </div>
    </section>
  `;
}

function reportDetail(alert, report) {
  return `
    <div class="detail-scroll report-page">
      <div class="report-head">
        <div>
          <div class="breadcrumb">
            <span>调查队列</span>
            <span>/</span>
            <span>${escapeHtml(report.caseId)}</span>
          </div>
          <div class="title-row">
            <span class="severity-pill ${escapeHtml(alert.severity)}">${severityLabels[alert.severity]}风险</span>
            <span class="outline-pill">${escapeHtml(alert.source)}</span>
            <span class="completed-pill">✓ 调查完成</span>
          </div>
          <h1>${escapeHtml(alert.title)}</h1>
          <p class="lead">${escapeHtml(alert.entity.user)} · ${escapeHtml(alert.entity.host)} · ${formatTime(alert.createdAt, true)}</p>
        </div>
        <button class="button button-ghost export-report" type="button">
          <svg viewBox="0 0 20 20" fill="none" aria-hidden="true">
            <path d="M10 3v9m0 0 3.5-3.5M10 12 6.5 8.5M4 14v2h12v-2" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>
          </svg>
          导出 JSON
        </button>
      </div>

      ${verdictBanner(report)}
      ${riskBreakdownPanel(report)}
      ${analystReviewPanel(report)}

      <div class="report-grid">
        <section class="panel attack-panel">
          <div class="panel-heading">
            <div>
              <span class="panel-kicker">ATTACK STORY</span>
              <h3>事件还原</h3>
            </div>
            <span class="panel-tag">${report.attackPath.length} 个关键阶段</span>
          </div>
          <div class="attack-path">
            ${report.attackPath
              .map(
                (step, index) => `
                  <div class="attack-step">
                    <span>${String(index + 1).padStart(2, "0")}</span>
                    <p>${escapeHtml(step)}</p>
                  </div>
                `
              )
              .join("")}
          </div>
          <div class="impact-box">
            <span>潜在影响</span>
            <p>${escapeHtml(report.impact)}</p>
          </div>
        </section>

        <aside class="panel response-panel">
          <div class="panel-heading">
            <div>
              <span class="panel-kicker">NEXT BEST ACTION</span>
              <h3>建议处置</h3>
            </div>
          </div>
          <div class="action-list">
            ${report.recommendedActions
              .map(
                (action) => `
                  <div class="action-item">
                    <span class="priority ${action.priority.toLowerCase()}">${action.priority}</span>
                    <div>
                      <strong>${escapeHtml(action.title)}</strong>
                      <p>${escapeHtml(action.detail)}</p>
                      <span class="action-mode">${action.mode === "human_approval" ? "需要人工批准" : "分析师复核"}</span>
                    </div>
                  </div>
                `
              )
              .join("")}
          </div>
        </aside>
      </div>

      <div class="report-grid lower-grid">
        <section class="panel">
          <div class="panel-heading">
            <div>
              <span class="panel-kicker">EVIDENCE CHAIN</span>
              <h3>关键证据</h3>
            </div>
            <span class="panel-tag">${report.evidence.length} 项</span>
          </div>
          <div class="evidence-list">
            ${report.evidence
              .slice(0, 8)
              .map(
                (item) => `
                  <details class="evidence-item">
                    <summary>
                      <span class="evidence-dot"></span>
                      <span class="evidence-copy">
                        <strong>${escapeHtml(item.title)}</strong>
                        <small>${escapeHtml(item.source)} · ${formatTime(item.timestamp, true)} · ${escapeHtml(item.id)}</small>
                      </span>
                      <span class="evidence-chevron">⌄</span>
                    </summary>
                    <div class="evidence-detail">
                      <p>${escapeHtml(item.summary)}</p>
                      <code>${escapeHtml(item.raw)}</code>
                    </div>
                  </details>
                `
              )
              .join("")}
          </div>
        </section>

        <section class="panel intel-panel">
          <div class="panel-heading">
            <div>
              <span class="panel-kicker">CONTEXT & INTELLIGENCE</span>
              <h3>情报与 ATT&CK</h3>
            </div>
          </div>
          <div class="intel-section">
            <small>可观察对象</small>
            ${
              report.observables.length
                ? report.observables
                    .map(
                      (item) => `
                        <div class="ioc-row">
                          <span class="ioc-type">${escapeHtml(item.type.toUpperCase())}</span>
                          <div>
                            <strong>${escapeHtml(item.value)}</strong>
                            <small>${escapeHtml(item.labels.join(" · "))}</small>
                          </div>
                          <span class="rep ${escapeHtml(item.reputation)}">${item.reputation === "malicious" ? "恶意" : "可信"}</span>
                        </div>
                      `
                    )
                    .join("")
                : `<div class="muted-box">没有命中外部情报对象</div>`
            }
          </div>
          <div class="intel-section">
            <small>ATT&CK 技术</small>
            <div class="technique-row">
              ${report.techniques
                .map(
                  (item) => `<span><b>${escapeHtml(item.id)}</b>${escapeHtml(item.name)}</span>`
                )
                .join("")}
            </div>
          </div>
          ${
            report.openQuestions.length
              ? `
                <div class="open-questions">
                  <small>仍待回答</small>
                  ${report.openQuestions.map((item) => `<p>→ ${escapeHtml(item)}</p>`).join("")}
                </div>
              `
              : ""
          }
        </section>
      </div>

      <section class="panel trace-panel">
        <div class="panel-heading">
          <div>
            <span class="panel-kicker">AGENT TRACE</span>
            <h3>调查轨迹</h3>
          </div>
          <span class="panel-tag">${report.trace.length} 次工具调用</span>
        </div>
        <div class="trace-list">
          ${report.trace
            .map(
              (step) => `
                <div class="trace-item">
                  <span class="trace-index">${String(step.step).padStart(2, "0")}</span>
                  <div>
                    <div class="trace-title">
                      <strong>${escapeHtml(step.label)}</strong>
                      <code>${escapeHtml(step.tool)}</code>
                      <span>✓ completed</span>
                    </div>
                    <p>${escapeHtml(step.output)}</p>
                  </div>
                </div>
              `
            )
            .join("")}
        </div>
        ${
          report.telemetryGaps.length
            ? `
              <div class="gap-note">
                <strong>遥测缺口</strong>
                <span>${report.telemetryGaps.map(escapeHtml).join(" · ")}</span>
              </div>
            `
            : ""
        }
      </section>

      <footer class="report-footer">
        <span>${escapeHtml(report.caseId)} · 由 TracePilot 生成</span>
        <span>结论可追溯，但最终处置仍需分析师确认</span>
      </footer>
    </div>
  `;
}

function providerSelect() {
  return `<label class="provider-select">
    <span>模型模式</span>
    <select id="pythonProvider">
      <option value="offline" ${state.pythonProvider === "offline" ? "selected" : ""}>离线 · 确定性管线</option>
      <option value="live" ${state.pythonProvider === "live" ? "selected" : ""}>真实模型 · .env 配置</option>
    </select>
  </label>`;
}

function pythonInitialDetail(alert) {
  const history = state.runHistory.get(alert.id) ?? [];
  return `
    <div class="detail-scroll">
      <div class="detail-head">
        <div>
          <div class="breadcrumb">
            <span>Python Agent 队列</span>
            <span>/</span>
            <span>${escapeHtml(alert.id)}</span>
          </div>
          <div class="title-row">
            <span class="severity-pill ${escapeHtml(alert.severity)}">${severityLabels[alert.severity]}风险</span>
            <span class="outline-pill">${escapeHtml(alert.source)}</span>
            <span class="engine-pill">LangChain Agent</span>
          </div>
          <h2>${escapeHtml(alert.title)}</h2>
          <p class="lead">${escapeHtml(alert.description)}</p>
        </div>
      </div>

      <div class="entity-grid">
        ${entityCard("账号", alert.entity.user, "U")}
        ${entityCard("主机", alert.entity.host, "H")}
        ${entityCard("来源地址", alert.entity.ip, "IP")}
        ${entityCard("检测规则", alert.rule, "R")}
      </div>

      <div class="preflight-grid">
        <section class="panel agent-brief">
          <div class="panel-kicker">TOOL CONTRACT</div>
          <h3>调查需要完成三项取证</h3>
          <div class="question-list">
            <div><span>01</span><p><code>search_telemetry</code> 取回关联事件与 evidence ID</p></div>
            <div><span>02</span><p><code>get_entity_context</code> 取回资产、账号与威胁情报</p></div>
            <div><span>03</span><p><code>search_security_knowledge</code> 检索带 citation ID 的分诊政策</p></div>
            <div><span>04</span><p>输出通过 Pydantic 与引用校验后才算完成</p></div>
          </div>
          <div class="tool-strip">
            <span>工具调用</span><i>→</i><span>结构校验</span><i>→</i>
            <span>引用校验</span><i>→</i><span>人工复核</span>
          </div>
        </section>

        <aside class="panel launch-card">
          <p class="panel-kicker">PYTHON AGENT</p>
          <h3>启动 Agent 调查</h3>
          <p>离线模式按固定流程取证，真实模型可选择工具。报告缺少必需工具的结果或引用失效时，将进入复核状态。</p>
          ${providerSelect()}
          <button class="button button-primary investigate" type="button" data-alert-id="${escapeHtml(alert.id)}">
            <span>开始调查</span>
          </button>
          <small class="safety-note"><span></span>只读工具 · 引用校验 · 结果写入 SQLite</small>
        </aside>
      </div>

  ${historyBlock(history, alert.id)}
    </div>
  `;
}

function historyBlock(history, alertId = null) {
  if (!history.length) return "";
  const displayed = alertId ? displayedPythonRun(alertId) : null;
  return `
    <section class="panel">
      <div class="panel-heading">
        <div>
          <span class="panel-kicker">RUN HISTORY</span>
          <h3>调查历史</h3>
        </div>
        <span class="panel-tag">${history.length} 次</span>
      </div>
      <div class="run-history">
        ${history
          .map(
            (run) => `
              <button
                class="run-row ${displayed?.run_id === run.run_id ? "active" : ""}"
                type="button"
                data-history-alert="${escapeHtml(alertId ?? "")}"
                data-history-run="${escapeHtml(run.run_id)}"
                title="打开这次调查的只读回放"
              >
                <code>${escapeHtml(run.run_id)}</code>
                <span class="status-pill ${escapeHtml(run.status)}">${escapeHtml(run.status)}</span>
                <span>${escapeHtml(run.verdict ?? "—")}</span>
                <span>${escapeHtml(run.model)}</span>
                <small>${formatTime(run.created_at, true)}${run.reviewed ? " · 已复核" : ""}</small>
              </button>
            `
          )
          .join("")}
      </div>
    </section>
  `;
}

function collectCitations(run) {
  const citations = new Map();
  for (const message of run.tool_messages ?? []) {
    if (message.tool_name !== "search_security_knowledge") continue;
    for (const result of message.result?.results ?? []) {
      citations.set(result.chunk_id, result);
    }
  }
  return citations;
}

function buildContractSection(run, hasOutput) {
  const checks = run.checks;
  if (!hasOutput || !checks) {
    return `
      <section class="panel">
        <div class="panel-heading">
          <div>
            <span class="panel-kicker">CODE-ENFORCED CONTRACT</span>
            <h3>调查契约校验</h3>
          </div>
          <span class="panel-tag warn">未校验</span>
        </div>
        <div class="gap-note">
          <strong>未校验：没有可校验的输出</strong>
          <span>该运行没有有效结论或没有契约检查结果；不能确认不存在的结论，请重试调查或转人工。</span>
        </div>
      </section>`;
  }
  const issues = checks.issues ?? [];
  const factLabels = {
    not_run: "未执行事实核查",
    not_applicable: "未触发良性前提",
    supported: "事实支持良性前提",
    conflicted: "存在反对良性判定的证据",
    incomplete: "良性证据缺口"
  };
  const factClass =
    checks.fact_status === "conflicted"
      ? "bad"
      : checks.fact_status === "incomplete" || checks.fact_status === "not_run"
        ? "warn"
        : "good";
  const missingTools = checks.missing_tools ?? [];
  const failedTools = checks.failed_tools ?? [];
  const factConflicts = checks.fact_conflicts ?? [];
  const factGaps = checks.fact_gaps ?? [];
  const conflictIds = checks.conflict_evidence_ids ?? [];
  const factHtml = [
    factConflicts.length
      ? `<div class="gap-note fact-conflict"><strong>反对良性判定的证据</strong><span>${factConflicts.map(escapeHtml).join(" · ")}</span></div>`
      : "",
    factGaps.length
      ? `<div class="gap-note"><strong>良性证据缺口</strong><span>${factGaps.map(escapeHtml).join(" · ")}</span></div>`
      : "",
    conflictIds.length
      ? `<div class="evidence-id-row">${conflictIds.map((id) => `<span class="evidence-id bad">${escapeHtml(id)}</span>`).join("")}</div>`
      : ""
  ].join("");
  const failedHtml = failedTools.length
    ? `<div class="gap-note"><strong>被拒绝的工具返回</strong><span>${failedTools
        .map((item) => `${escapeHtml(item.tool_name ?? "未知工具")}: ${escapeHtml(item.reason ?? "未知原因")}（${escapeHtml(item.tool_call_id ?? "无 ID")}）`)
        .join(" · ")}</span></div>`
    : "";
  return `
    <section class="panel">
      <div class="panel-heading">
        <div>
          <span class="panel-kicker">CODE-ENFORCED CONTRACT</span>
          <h3>调查契约校验</h3>
        </div>
        <span class="panel-tag">${issues.length} 项问题</span>
      </div>
      <div class="check-grid">
        <span class="${missingTools.length ? "bad" : "good"}">
          必需工具 ${missingTools.length ? `缺失：${escapeHtml(missingTools.join(", "))}` : "全部成功"}
        </span>
        <span class="${checks.evidence_ids_valid === false ? "bad" : "good"}">
          证据 ID ${checks.evidence_ids_valid === false ? "含编造" : "全部有效"}
        </span>
        <span class="${checks.citations_valid === false ? "bad" : "good"}">
          引用 ID ${checks.citations_valid === false ? "含编造" : "全部有效"}
        </span>
        <span class="${factClass}">${escapeHtml(factLabels[checks.fact_status] ?? checks.fact_status ?? "未校验")}</span>
        <span class="${checks.repair_attempted ? "warn" : "good"}">
          ${checks.repair_attempted ? "已触发一次修复" : "无需修复"}
        </span>
        <span class="${checks.knowledge_gap ? "warn" : "good"}">
          ${checks.knowledge_gap ? "知识库无匹配（知识缺口）" : "无知识缺口标记"}
        </span>
      </div>
      ${factHtml}
      ${failedHtml}
      ${
        issues.length
          ? `<div class="gap-note"><strong>问题</strong><span>${escapeHtml(issues.join(" · "))}</span></div>`
          : ""
      }
    </section>`;
}

function buildKnowledgeReplaySection(run, output, validation, hasOutput) {
  const hits = Array.isArray(run.retrieval_hits) ? run.retrieval_hits : [];
  const finalIds = hasOutput ? (output.citation_ids ?? []) : [];
  const validCitations = new Set(validation.valid_citation_ids ?? []);
  const invalidCitations = new Set(validation.invalid_citation_ids ?? []);
  const outsideScope = new Set(validation.out_of_scope_citation_ids ?? []);
  const hitById = new Map();
  for (const hit of hits) {
    if (hit.chunk_id && !hitById.has(hit.chunk_id)) hitById.set(hit.chunk_id, hit);
  }
  const retrievalStatus = run.retrieval_status ?? (run.use_rag ? "unavailable" : "disabled");
  const statusLabels = {
    disabled: "未启用",
    matched: "有命中",
    no_match: "无匹配",
    failed: "检索失败/无可用返回",
    not_attempted: "未执行检索",
    unavailable: "无可信回放数据"
  };
  let retrievalBody;
  if (!run.use_rag) {
    retrievalBody = `<div class="muted-box">本次未启用知识库检索；不要求知识引用，citation_ids 为空数组是正常行为。</div>`;
  } else if (retrievalStatus === "no_match") {
    retrievalBody = `<div class="gap-note"><strong>知识缺口</strong><span>检索成功但没有正分命中，未强行引用任何知识片段；模型应在 telemetry_gaps 中说明。</span></div>`;
  } else if (retrievalStatus === "failed") {
    retrievalBody = `<div class="gap-note"><strong>检索失败或无可信返回</strong><span>超时、异常、解析失败或未绑定当前 run 的结果已从可引用集合排除，当前知识引用未校验。</span></div>`;
  } else if (!hits.length) {
    retrievalBody = `<div class="gap-note"><strong>没有成功绑定的检索结果</strong><span>${escapeHtml(statusLabels[retrievalStatus] ?? retrievalStatus)}；旧记录可能未保存工具返回，不能确认引用是否充分。</span></div>`;
  } else {
    retrievalBody = `<div class="citation-list">${hits
      .map((hit) => {
        const score = typeof hit.score === "number" ? hit.score.toFixed(4) : hit.score ?? "—";
        const cited = Boolean(hit.cited_in_final);
        return `
          <details class="citation-card retrieval-hit ${cited ? "cited" : ""}">
            <summary>
              <code>${escapeHtml(hit.chunk_id)}</code>
              <strong>${escapeHtml(hit.title ?? "")}</strong>
              <small>${escapeHtml(hit.heading ?? "")} · score ${escapeHtml(score)} · ${escapeHtml(hit.query ?? "")}</small>
              <span class="status-pill ${cited ? "ok" : "needs_review"}">${cited ? "最终已引用" : "仅检索命中，未最终引用"}</span>
            </summary>
            <p>${escapeHtml(hit.content ?? "")}</p>
            <p class="retrieval-query">tool_call_id：${escapeHtml(hit.tool_call_id ?? "—")} · 查询：${escapeHtml(hit.query ?? "—")}</p>
          </details>`;
      })
      .join("")}</div>`;
  }
  let finalBody;
  if (!hasOutput) {
    finalBody = `<div class="gap-note"><strong>未校验</strong><span>没有可用输出，不能确认知识引用。</span></div>`;
  } else if (!finalIds.length) {
    if (!run.use_rag) {
      finalBody = `<div class="muted-box">未启用检索：最终引用为空数组是正常行为。</div>`;
    } else if (retrievalStatus === "no_match") {
      finalBody = `<div class="gap-note"><strong>无匹配，未强行引用</strong><span>本次检索无正分命中，最终 citation_ids 为空（正确行为），并应披露知识缺口。</span></div>`;
    } else if (hits.length) {
      finalBody = `<div class="gap-note"><strong>有命中但最终漏引</strong><span>本次检索有结果，但 output.citation_ids 为空；代码最多修复一次，仍为空则需人工复核。</span></div>`;
    } else {
      finalBody = `<div class="muted-box">最终没有知识引用。</div>`;
    }
  } else {
    finalBody = `<div class="final-citation-list">${finalIds
      .map((id) => {
        const invalid = invalidCitations.has(id);
        const valid = validCitations.has(id);
        const hit = hitById.get(id);
        const mismatch = outsideScope.has(id);
        const badge = invalid ? "非法引用" : mismatch ? "手册领域不符" : valid ? "ID 有效 · 内容待核" : "未校验";
        const badgeClass = invalid || mismatch ? "validation_failed" : "needs_review";
        const source = hit ? `${hit.title ?? ""} · ${hit.heading ?? ""}` : "本次工具返回中不存在此 ID";
        return `<div class="final-citation"><code>${escapeHtml(id)}</code><span class="status-pill ${badgeClass}">${badge}</span><span>${escapeHtml(source)}</span></div>`;
      })
      .join("")}</div>`;
  }
  return `
    <section class="panel">
      <div class="panel-heading">
        <div>
          <span class="panel-kicker">RETRIEVAL &amp; FINAL CITATIONS</span>
          <h3>知识检索结果与最终引用</h3>
        </div>
        <span class="panel-tag">${hits.length} 条检索命中 / ${finalIds.length} 个最终引用</span>
      </div>
      <p class="replay-note">检索结果来自成功绑定到本次 run 的工具返回；最终引用来自模型输出 citation_ids。ID 合法性独立校验，ID 合法不等于语义支持；语义支持仍需人工审查。</p>
      <p class="replay-section-title">检索结果（工具返回，不一定是最终引用） · ${escapeHtml(statusLabels[retrievalStatus] ?? retrievalStatus)}</p>
      ${retrievalBody}
      <p class="replay-section-title">最终引用（output.citation_ids）</p>
      ${finalBody}
    </section>`;
}

function buildEvidenceReplaySection(run, output, validation, hasOutput) {
  const evidenceIds = hasOutput ? (output.evidence_ids ?? []) : [];
  const snapshots = new Map(
    (run.evidence_snapshots ?? []).map((item) => [item.evidence_id, item])
  );
  const invalidIds = new Set(validation.invalid_evidence_ids ?? []);
  const missingIds = new Set(run.missing_evidence_snapshot_ids ?? []);
  const availableCount = (run.available_evidence_ids ?? []).length;
  const validCount = evidenceIds.filter((id) => !invalidIds.has(id)).length;
  const coverageLabels = {
    complete: "快照可展开",
    partial: "部分快照缺失",
    missing: "原始日志快照缺失",
    no_output: "未校验",
    no_evidence_ids: "无证据 ID"
  };
  let body;
  if (!hasOutput) {
    body = `<div class="muted-box">未校验：没有可用结论，不能确认证据或展开原始日志快照。</div>`;
  } else if (!evidenceIds.length) {
    body = `<div class="muted-box">最终输出没有证据 ID</div>`;
  } else {
    body = `<div class="evidence-snapshot-list">${evidenceIds
      .map((id) => {
        const snapshot = snapshots.get(id);
        const invalid = invalidIds.has(id);
        const missing = missingIds.has(id) || !snapshot;
        const statusBadge = invalid ? "无效 ID" : "有效 ID";
        const meta = snapshot
          ? `${snapshot.source ?? "telemetry"}${snapshot.timestamp ? ` · ${formatTime(snapshot.timestamp, true)}` : ""}`
          : "原始日志快照缺失";
        let detail;
        if (!snapshot) {
          detail = `<div class="gap-note"><strong>原始日志快照缺失</strong><span>${
            invalid
              ? "该 ID 未在本次工具成功返回中出现，属于非法证据 ID，无法回放。"
              : "这条旧记录未保存此证据的原始日志快照，无法从证据 ID 展开日志。"
          }</span></div>`;
        } else {
          detail = `
            <div class="evidence-detail">
              <p>${escapeHtml(snapshot.message ?? "")}</p>
              <pre class="raw-snapshot"><code>${escapeHtml(snapshot.raw || "（原始日志为空）")}</code></pre>
              <details class="snapshot-json">
                <summary>结构化快照</summary>
                <pre><code>${escapeHtml(JSON.stringify(snapshot.details ?? {}, null, 2))}</code></pre>
              </details>
            </div>`;
        }
        return `
          <details class="evidence-snapshot ${missing ? "missing" : ""}">
            <summary>
              <code>${escapeHtml(id)}</code>
              <span class="status-pill ${invalid ? "validation_failed" : "ok"}">${statusBadge}</span>
              <small>${escapeHtml(meta)}</small>
            </summary>
            ${detail}
          </details>`;
      })
      .join("")}</div>`;
  }
  return `
    <section class="panel">
      <div class="panel-heading">
        <div>
          <span class="panel-kicker">EVIDENCE &amp; RAW SNAPSHOTS</span>
          <h3>证据与原始日志回放</h3>
        </div>
        <span class="panel-tag">${escapeHtml(coverageLabels[run.snapshot_coverage] ?? run.snapshot_coverage ?? "未校验")}</span>
      </div>
      <p class="replay-note">当次工具成功返回 ${availableCount} 条证据；最终输出引用 ${evidenceIds.length} 条（${validCount} 条 ID 合法）。点击证据 ID 展开该次 run 保存的原始日志快照；旧记录无快照时明确显示缺失。</p>
      ${body}
    </section>`;
}

function pythonReviewPanel(run) {
  const review = run.review;
  const hasOutput = hasUsableOutput(run);
  const decisions = [
    { value: "confirm_agent", title: "确认 Agent 结论", detail: "同意判定并进入处置流程" },
    { value: "mark_benign", title: "改判误报", detail: "上下文足以证明活动正常" },
    { value: "escalate", title: "升级应急", detail: "需要更高权限介入" }
  ];

  return `
    <section class="panel analyst-review-panel">
      <div class="panel-heading">
        <div>
          <span class="panel-kicker">HUMAN REVIEW</span>
          <h3>分析师复核</h3>
        </div>
        <span class="panel-tag">${review ? "已记录复核" : "等待人工决定"}</span>
      </div>
      ${
        hasOutput
          ? ""
          : `<div class="gap-note"><strong>未校验</strong><span>没有可确认的有效结论。可以重试调查、改判或升级应急；不能确认不存在的 Agent 结论。</span></div>`
      }
      <div class="review-choice-grid">
        ${decisions
          .map(
            (decision) => {
              const unavailable = decision.value === "confirm_agent" && !hasOutput;
              return `
              <button
                class="review-choice ${review?.decision === decision.value ? "selected" : ""} ${unavailable ? "disabled" : ""}"
                type="button"
                data-review-decision="${decision.value}"
                aria-pressed="${review?.decision === decision.value}"
                ${unavailable ? "disabled" : ""}
              >
                <strong>${unavailable ? "确认 Agent 结论（不可用）" : decision.title}</strong>
                <small>${unavailable ? "没有可确认的有效结论，请重试或转人工" : decision.detail}</small>
              </button>
            `;
            }
          )
          .join("")}
      </div>
      <label class="review-note">
        <span>复核依据</span>
        <textarea id="reviewNote" maxlength="2000" placeholder="记录关键证据、业务确认结果或升级原因…">${escapeHtml(review?.note ?? "")}</textarea>
      </label>
      <div class="review-footer">
        <span>${review ? "上次复核人：" + escapeHtml(review.reviewer) : "复核人：analyst-01"}</span>
        ${review ? `<small>上次复核：${formatTime(review.reviewed_at, true)}</small>` : `<small>复核记录写入 SQLite</small>`}
        <button class="button button-primary save-review" type="button">保存复核</button>
      </div>
    </section>
  `;
}

function pythonReportDetail(alert, run) {
  const output = run.output;
  const validation = run.citation_validation ?? {};
  const hasOutput = hasUsableOutput(run);
  const statusLabels = {
    ok: "契约校验通过",
    needs_review: "待人工复核",
    validation_failed: "未校验 · 输出无效",
    execution_failed: "未校验 · 执行失败"
  };
  const replayBadge =
    state.pythonRuns.get(alert.id)?.run_id === run.run_id
      ? ""
      : `<span class="outline-pill">历史回放</span>`;
  const view = hasOutput
    ? {
        verdict: output.verdict,
        riskScore: output.risk_score,
        summary: output.summary,
        confidence: output.confidence
      }
    : null;

  return `
    <div class="detail-scroll report-page">
      <div class="report-head">
        <div>
          <div class="breadcrumb">
            <span>Python Agent 报告</span>
            <span>/</span>
            <span>${escapeHtml(run.run_id ?? run.alert_id)}</span>
          </div>
          <div class="title-row">
            <span class="severity-pill ${escapeHtml(alert.severity)}">${severityLabels[alert.severity]}风险</span>
            <span class="engine-pill">${escapeHtml(run.model)}</span>
            <span class="status-pill ${escapeHtml(run.status)}">${statusLabels[run.status] ?? run.status}</span>
            ${replayBadge}
          </div>
          <h1>${escapeHtml(alert.title)}</h1>
          <p class="lead">${escapeHtml(alert.entity.user)} · ${escapeHtml(alert.entity.host)} · ${run.latency_ms?.toFixed?.(0) ?? 0} ms · ${run.created_at ? formatTime(run.created_at, true) : "历史运行"}</p>
        </div>
        <div class="run-actions">
          ${providerSelect()}
          <div>
            <button class="button button-primary ${hasOutput ? "investigate" : "retry-investigation"}" type="button" data-alert-id="${escapeHtml(alert.id)}">${hasOutput ? "再次调查" : "重试调查"}</button>
            <button class="button button-ghost export-report" type="button">导出 JSON</button>
          </div>
        </div>
      </div>

      ${
        hasOutput && view
          ? verdictBanner(view, run.status === "needs_review")
          : `<section class="panel"><div class="gap-note"><strong>未校验：没有可用结论</strong><span>${escapeHtml(run.error ?? "运行没有产生可校验的最终 JSON。")}</span></div><div class="replay-actions"><span>可在上方重试调查，或在下方选择“升级应急”并保存复核。</span></div></section>`
      }

      ${pythonReviewPanel(run)}

      ${buildContractSection(run, hasOutput)}

      ${buildKnowledgeReplaySection(run, output, validation, hasOutput)}

      <section class="panel trace-panel">
        <div class="panel-heading">
          <div>
            <span class="panel-kicker">TOOL CALLS</span>
            <h3>工具调用轨迹</h3>
          </div>
          <span class="panel-tag">${(run.tool_calls ?? []).length} 次</span>
        </div>
        <div class="trace-list">
          ${(run.tool_calls ?? [])
            .map(
              (call, index) => `
                <div class="trace-item">
                  <span class="trace-index">${String(index + 1).padStart(2, "0")}</span>
                  <div>
                    <div class="trace-title">
                      <code>${escapeHtml(call.name)}</code>
                    </div>
                    <p>${escapeHtml(JSON.stringify(call.args ?? {}))}</p>
                  </div>
                </div>
              `
            )
            .join("")}
        </div>
        ${
          (output?.telemetry_gaps ?? []).length
            ? `<div class="gap-note"><strong>遥测缺口</strong><span>${escapeHtml(output.telemetry_gaps.join(" · "))}</span></div>`
            : ""
        }
      </section>

      ${buildEvidenceReplaySection(run, output, validation, hasOutput)}

      <section class="panel">
        <div class="panel-heading">
          <div>
            <span class="panel-kicker">NEXT BEST ACTION</span>
            <h3>建议处置</h3>
          </div>
        </div>
        <div class="action-list">
          ${
            hasOutput
              ? (output.recommended_actions ?? [])
                  .map(
                    (action) => `
                      <div class="action-item">
                        <span class="priority p2">建议</span>
                        <div><strong>${escapeHtml(action)}</strong></div>
                      </div>`
                  )
                  .join("") || `<div class="muted-box">没有处置建议</div>`
              : `<div class="muted-box">未校验：没有可用结论，不能生成或确认处置建议。</div>`
          }
        </div>
      </section>

      ${historyBlock(state.runHistory.get(alert.id) ?? [], alert.id)}

      <footer class="report-footer">
        <span>${escapeHtml(run.run_id ?? "")} · Python Agent · ${escapeHtml(run.provider)}</span>
        <span>历史回放为只读，不调用模型；记录写入 SQLite，重启后仍可查</span>
      </footer>
    </div>
  `;
}

function renderDetail() {
  const alert = state.alerts.find((item) => item.id === state.activeId);
  if (!alert) {
    detailPanel.innerHTML = `
      <div class="loading-screen">
        <div class="empty-globe">◇</div>
        <p>从左侧选择一条告警开始调查</p>
      </div>
    `;
    return;
  }

  if (state.isInvestigating && state.investigatingId === alert.id) {
    detailPanel.innerHTML = loadingDetail(alert, state.loadingStage);
    const progress = document.querySelector("#loadingProgress");
    if (progress) progress.style.width = `${state.loadingProgress}%`;
    return;
  }

  if (alert.engine === "python") {
    const run = displayedPythonRun(alert.id);
    detailPanel.innerHTML = run ? pythonReportDetail(alert, run) : pythonInitialDetail(alert);
  } else {
    const report = state.cases.get(alert.id);
    detailPanel.innerHTML = report ? reportDetail(alert, report) : initialDetail(alert);
  }
  detailPanel.scrollTop = 0;
}

async function investigate(alertId) {
  if (state.isInvestigating || state.pendingReplay || state.savingReview) return;
  state.activeId = alertId;
  state.isInvestigating = true;
  state.investigatingId = alertId;
  state.loadingStage = investigationStages[0];
  state.loadingProgress = 12;
  renderQueue();
  renderDetail();

  let stageIndex = 0;
  const interval = setInterval(() => {
    stageIndex = Math.min(stageIndex + 1, investigationStages.length - 1);
    state.loadingStage = investigationStages[stageIndex];
    state.loadingProgress = Math.min(88, 12 + stageIndex * 19);
    renderDetail();
  }, 420);

  try {
    const alertMeta = state.alerts.find((item) => item.id === alertId);
    const engine = alertMeta?.engine ?? "rules";
    const [report] = await Promise.all([
      api("/api/investigate", {
        method: "POST",
        body: JSON.stringify({
          alertId,
          engine,
          provider: engine === "python" ? state.pythonProvider : undefined
        })
      }),
      new Promise((resolve) => setTimeout(resolve, 1900))
    ]);
    clearInterval(interval);
    state.loadingStage = "正在整理证据链与处置建议…";
    state.loadingProgress = 100;
    renderDetail();
    await new Promise((resolve) => setTimeout(resolve, 260));

    if (engine === "python") {
      state.pythonRuns.set(alertId, report);
      state.viewedRuns.delete(alertId);
      await loadRunHistory(alertId);
    } else {
      state.cases.set(alertId, report);
    }

    const alert = state.alerts.find((item) => item.id === alertId);
    alert.investigated = true;
    alert.verdict = engine === "python" && report.status !== "ok"
      ? null
      : report.verdict ?? report.output?.verdict ?? null;
    alert.riskScore = report.riskScore ?? report.output?.risk_score ?? null;
    showToast(
      report.status && report.status !== "ok"
        ? `调查完成，但结果为「${report.status}」`
        : "调查完成，证据链已生成",
      report.status && report.status !== "ok" ? "info" : "success"
    );
  } catch (error) {
    clearInterval(interval);
    showToast(error.message, "error");
  } finally {
    state.isInvestigating = false;
    state.investigatingId = null;
    state.loadingStage = "";
    state.loadingProgress = 0;
    renderQueue();
    renderDetail();
  }
}

async function loadRunHistory(alertId) {
  const request = Symbol();
  state.historyRequests.set(alertId, request);
  try {
    const payload = await api(
      `/api/python/alerts/${encodeURIComponent(alertId)}/runs`
    );
    if (state.historyRequests.get(alertId) !== request) return;
    state.runHistory.set(alertId, payload.runs ?? []);
    renderQueue();
  } catch {
    if (state.historyRequests.get(alertId) === request && state.activeId === alertId) {
      showToast("历史记录加载失败，请重新选择告警", "error");
    }
  } finally {
    if (state.historyRequests.get(alertId) === request) state.historyRequests.delete(alertId);
  }
}

function syncRunActions() {
  const busy = Boolean(state.pendingReplay || state.savingReview);
  detailPanel.querySelectorAll(".save-review, .export-report, .investigate, .retry-investigation, #pythonProvider")
    .forEach((element) => { element.disabled = busy; });
  detailPanel.querySelectorAll("[data-history-run], .review-choice:not(.disabled), #reviewNote")
    .forEach((element) => { element.disabled = state.savingReview; });
}

async function openRunHistory(alertId, runId) {
  if (!runId || alertId !== state.activeId || state.savingReview || state.isInvestigating) return;
  const request = Symbol();
  state.pendingReplay = request;
  syncRunActions();
  try {
    const run = await api(`/api/python/runs/${encodeURIComponent(runId)}`);
    if (state.pendingReplay !== request || state.activeId !== alertId) return;
    if (run.alert_id !== alertId || run.run_id !== runId) {
      throw new Error("回放响应与所选调查记录不一致");
    }
    state.viewedRuns.set(alertId, run);
    renderDetail();
    showToast(`已打开历史运行 ${runId}（只读回放）`, "success");
  } catch (error) {
    if (state.pendingReplay === request) showToast(error.message, "error");
  } finally {
    if (state.pendingReplay === request) {
      state.pendingReplay = null;
      syncRunActions();
    }
  }
}

function selectAlert(alertId) {
  if (state.isInvestigating || state.savingReview) return;
  state.pendingReplay = null;
  state.activeId = alertId;
  renderQueue();
  const alert = state.alerts.find((item) => item.id === alertId);
  if (alert?.engine === "python" && !state.runHistory.has(alertId)) {
    loadRunHistory(alertId).then(() => {
      if (state.activeId === alertId) renderDetail();
    });
  }
  renderDetail();
}

async function resetDemo() {
  if (state.isInvestigating || state.savingReview) return;
  state.pendingReplay = null;
  await api("/api/reset", { method: "POST" });
  state.cases.clear();
  state.alerts = state.alerts.map((alert) => alert.engine === "python" ? alert : ({
    ...alert,
    investigated: false,
    verdict: null,
    riskScore: null
  }));
  state.activeId =
    state.alerts.find((item) => item.severity === "critical")?.id ??
    state.alerts[0]?.id;
  renderQueue();
  renderDetail();
  showToast("规则案例已重置，Python 调查记录保留", "success");
}

function selectAnalystDecision(button) {
  detailPanel.querySelectorAll(".review-choice").forEach((item) => {
    const selected = item === button;
    item.classList.toggle("selected", selected);
    item.setAttribute("aria-pressed", String(selected));
  });
}

async function saveAnalystReview() {
  if (state.pendingReplay || state.savingReview || state.isInvestigating) return;
  const alert = state.alerts.find((item) => item.id === state.activeId);
  const selected = detailPanel.querySelector(
    ".review-choice.selected[data-review-decision]"
  );

  if (!selected) {
    showToast("请先选择复核结论", "error");
    return;
  }

  const note = detailPanel.querySelector("#reviewNote")?.value ?? "";
  const saveButton = detailPanel.querySelector(".save-review");
  if (saveButton) {
    saveButton.disabled = true;
    saveButton.textContent = "正在保存…";
  }
  const restoreSaveButton = () => {
    if (saveButton) {
      saveButton.disabled = false;
      saveButton.textContent = "保存复核";
    }
  };

  if (alert?.engine === "python") {
    const run = displayedPythonRun(alert.id);
    if (!run?.run_id) {
      restoreSaveButton();
      showToast("找不到可复核的调查记录", "error");
      return;
    }
    if (selected.dataset.reviewDecision === "confirm_agent" && !hasUsableOutput(run)) {
      restoreSaveButton();
      showToast("没有可确认的有效结论，请重试或转人工", "error");
      return;
    }
    state.savingReview = true;
    syncRunActions();
    try {
      const updated = await api(
        `/api/python/runs/${encodeURIComponent(run.run_id)}/disposition`,
        {
          method: "POST",
          body: JSON.stringify({
            decision: selected.dataset.reviewDecision,
            note,
            reviewer: "analyst-01"
          })
        }
      );
      if (updated.alert_id !== alert.id || updated.run_id !== run.run_id ||
          (updated.review?.run_id && updated.review.run_id !== run.run_id)) {
        throw new Error("复核响应与所选调查记录不一致，请重新加载记录");
      }
      if (state.pythonRuns.get(alert.id)?.run_id === updated.run_id) {
        state.pythonRuns.set(alert.id, updated);
      }
      if (state.viewedRuns.get(alert.id)?.run_id === updated.run_id) {
        state.viewedRuns.set(alert.id, updated);
      }
      await loadRunHistory(alert.id);
      renderDetail();
      showToast("分析师复核已写入 SQLite", "success");
    } catch (error) {
      restoreSaveButton();
      showToast(error.message, "error");
    } finally {
      state.savingReview = false;
      syncRunActions();
    }
    return;
  }

  const report = state.cases.get(state.activeId);
  if (!report) {
    restoreSaveButton();
    return;
  }
  try {
    const updatedReport = await api(
      `/api/cases/${encodeURIComponent(report.caseId)}/disposition`,
      {
        method: "POST",
        body: JSON.stringify({
          decision: selected.dataset.reviewDecision,
          note,
          reviewer: "analyst-01"
        })
      }
    );

    state.cases.set(updatedReport.alertId, updatedReport);
    renderDetail();
    showToast("分析师复核已保存", "success");
  } catch (error) {
    if (saveButton) {
      saveButton.disabled = false;
      saveButton.textContent = "保存复核";
    }
    showToast(error.message, "error");
  }
}

alertList.addEventListener("click", (event) => {
  const card = event.target.closest("[data-alert-id]");
  if (card) selectAlert(card.dataset.alertId);
});

detailPanel.addEventListener("click", (event) => {
  const historyRun = event.target.closest("[data-history-run]");
  if (historyRun) {
    openRunHistory(
      historyRun.dataset.historyAlert || state.activeId,
      historyRun.dataset.historyRun
    );
    return;
  }

  const reviewChoice = event.target.closest("[data-review-decision]");
  if (reviewChoice) {
    if (reviewChoice.disabled) return;
    selectAnalystDecision(reviewChoice);
    return;
  }

  const saveReviewButton = event.target.closest(".save-review");
  if (saveReviewButton) {
    saveAnalystReview();
    return;
  }
  const investigateButton = event.target.closest(".investigate");
  if (investigateButton) {
    investigate(investigateButton.dataset.alertId);
    return;
  }
  const retryButton = event.target.closest(".retry-investigation");
  if (retryButton) {
    investigate(retryButton.dataset.alertId);
    return;
  }

  const exportButton = event.target.closest(".export-report");
  if (exportButton) {
    if (state.pendingReplay || state.savingReview || state.isInvestigating) return;
    const alert = state.alerts.find((item) => item.id === state.activeId);
    const report =
      alert?.engine === "python"
        ? displayedPythonRun(state.activeId)
        : state.cases.get(state.activeId);
    if (!report) return;
    const fileName = report.run_id ?? report.caseId ?? "report";
    const blob = new Blob([JSON.stringify(report, null, 2)], {
      type: "application/json"
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `${fileName}.json`;
    link.click();
    URL.revokeObjectURL(url);
    showToast("调查报告已导出", "success");
  }
});

detailPanel.addEventListener("change", (event) => {
  if (event.target.id !== "pythonProvider") return;
  state.pythonProvider = event.target.value;
});

searchInput.addEventListener("input", (event) => {
  state.search = event.target.value;
  renderQueue();
});

filterRow.addEventListener("click", (event) => {
  const button = event.target.closest("[data-filter]");
  if (!button) return;
  state.filter = button.dataset.filter;
  filterRow.querySelectorAll(".filter").forEach((item) => {
    item.classList.toggle("active", item === button);
  });
  renderQueue();
});

document.querySelector("#resetDemo").addEventListener("click", resetDemo);

loadAlerts().catch((error) => {
  alertList.innerHTML = "";
  detailPanel.innerHTML = `
    <div class="loading-screen">
      <div class="empty-globe">!</div>
      <p>${escapeHtml(error.message)}</p>
    </div>
  `;
  showToast("无法连接调查服务", "error");
});
