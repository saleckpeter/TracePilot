import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import vm from "node:vm";

const ALERT_ID = "ALT-PY-001";
const RUN_OK = "RUN-OLD-OK";
const RUN_FAIL = "RUN-OLD-FAIL";

function makeElement() {
  return {
    innerHTML: "",
    textContent: "",
    className: "",
    style: {},
    scrollTop: 0,
    disabled: false,
    listeners: {},
    addEventListener(type, callback) { this.listeners[type] = callback; },
    querySelector() { return null; },
    querySelectorAll() { return []; },
    setAttribute() {},
    classList: { toggle() {} }
  };
}

function successfulRun() {
  return {
    run_id: RUN_OK,
    alert_id: ALERT_ID,
    provider: "offline",
    model: "offline-policy",
    use_rag: true,
    status: "ok",
    created_at: "2026-11-16T01:02:03+00:00",
    latency_ms: 12.5,
    output: {
      verdict: "malicious",
      confidence: 0.9,
      risk_score: 80,
      summary: "测试结论",
      evidence_ids: ["EV-1"],
      citation_ids: ["KB-1"],
      recommended_actions: ["人工确认"],
      telemetry_gaps: []
    },
    tool_calls: [{ name: "search_telemetry", args: { alert_id: ALERT_ID }, id: "c1" }],
    available_evidence_ids: ["EV-1", "EV-UNUSED"],
    available_citation_ids: ["KB-1"],
    citation_validation: {
      valid_evidence_ids: ["EV-1"],
      invalid_evidence_ids: [],
      valid_citation_ids: ["KB-1"],
      invalid_citation_ids: []
    },
    checks: {
      required_tools: ["search_telemetry", "get_entity_context", "search_security_knowledge"],
      executed_tools: ["search_telemetry", "get_entity_context", "search_security_knowledge"],
      successful_tools: ["search_telemetry", "get_entity_context", "search_security_knowledge"],
      missing_tools: [],
      failed_tools: [],
      evidence_ids_valid: true,
      citations_valid: true,
      repair_attempted: false,
      fact_status: "not_applicable",
      fact_conflicts: [],
      fact_gaps: [],
      conflict_evidence_ids: [],
      knowledge_gap: false,
      issues: []
    },
    review: null,
    evidence_snapshots: [{
      evidence_id: "EV-1",
      kind: "event",
      source: "EDR",
      timestamp: "2026-11-07T01:12:08Z",
      message: "事件摘要",
      raw: "RAW-SNAPSHOT-WINWORD-line-1",
      details: { process: "WINWORD.EXE" },
      tool_call_id: "c1"
    }],
    missing_evidence_snapshot_ids: [],
    snapshot_coverage: "complete",
    retrieval_hits: [{
      chunk_id: "KB-1",
      title: "分诊手册",
      heading: "恶意判定",
      content: "规则正文",
      score: 3.21,
      query: "powershell 分诊",
      tool_call_id: "c3",
      cited_in_final: true
    }],
    retrieval_status: "matched"
  };
}

function failedRun() {
  return {
    run_id: RUN_FAIL,
    alert_id: ALERT_ID,
    provider: "offline",
    model: "offline-policy",
    use_rag: true,
    status: "execution_failed",
    created_at: "2026-11-16T01:05:00+00:00",
    latency_ms: 1,
    output: null,
    tool_calls: [],
    available_evidence_ids: [],
    available_citation_ids: [],
    citation_validation: {
      valid_evidence_ids: [], invalid_evidence_ids: [],
      valid_citation_ids: [], invalid_citation_ids: []
    },
    checks: null,
    review: null,
    error: "simulated timeout",
    evidence_snapshots: [],
    missing_evidence_snapshot_ids: [],
    snapshot_coverage: "no_output",
    retrieval_hits: [],
    retrieval_status: "unavailable"
  };
}

function jsonResponse(payload, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    async json() { return payload; }
  };
}

async function waitFor(predicate, timeoutMs = 1500) {
  const started = Date.now();
  while (!predicate()) {
    if (Date.now() - started > timeoutMs) throw new Error("waitFor timed out");
    await new Promise((resolve) => setTimeout(resolve, 2));
  }
}

async function setupFrontend(intercept) {
  const source = await readFile(new URL("../public/app.js", import.meta.url), "utf8");
  const elements = new Map();
  const document = {
    querySelector(selector) {
      if (!elements.has(selector)) elements.set(selector, makeElement());
      return elements.get(selector);
    },
    createElement() { return makeElement(); }
  };
  const requests = [];
  const fetch = async (url, options = {}) => {
    const method = options.method ?? "GET";
    requests.push({ url, method, body: options.body });
    const response = intercept?.(url, method, options.body);
    if (response !== undefined) return response;
    if (url === "/api/alerts") return jsonResponse({ alerts: [] });
    if (url === "/api/cases") return jsonResponse({ cases: [] });
    if (url === "/api/python/alerts") {
      return jsonResponse({ alerts: [{
        alert_id: ALERT_ID, title: "测试告警", severity: "high", source: "EDR",
        kind: "endpoint", rule: "Test rule",
        entity: { user: "u", host: "h", ip: "10.0.0.1" },
        run_count: 2, has_ground_truth: true
      }] });
    }
    if (url === `/api/python/alerts/${ALERT_ID}/runs`) {
      return jsonResponse({ alert_id: ALERT_ID, runs: [
        { run_id: RUN_OK, alert_id: ALERT_ID, provider: "offline", model: "offline-policy", status: "ok", verdict: "malicious", risk_score: 80, created_at: "2026-11-16T01:02:03+00:00", reviewed: false },
        { run_id: RUN_FAIL, alert_id: ALERT_ID, provider: "offline", model: "offline-policy", status: "execution_failed", verdict: null, risk_score: null, created_at: "2026-11-16T01:05:00+00:00", reviewed: false }
      ] });
    }
    if (url === `/api/python/runs/${RUN_OK}` && method === "GET") return jsonResponse(successfulRun());
    if (url === `/api/python/runs/${RUN_FAIL}` && method === "GET") return jsonResponse(failedRun());
    throw new Error(`Unexpected fetch: ${method} ${url}`);
  };
  const sandbox = {
    document,
    window: { location: { search: "" } },
    fetch,
    console,
    URL,
    URLSearchParams,
    Blob,
    Intl,
    setTimeout: (fn, ms) => (ms >= 2600 ? 0 : setTimeout(fn, 0)),
    clearTimeout,
    setInterval,
    clearInterval
  };
  const context = vm.createContext(sandbox);
  vm.runInContext(
    `${source}\n;globalThis.__tracepilotTest = { state, selectAlert, loadRunHistory, openRunHistory, renderDetail, displayedPythonRun, historyBlock, pythonReportDetail, investigate, saveAnalystReview, renderQueue };`,
    context
  );
  const api = context.__tracepilotTest;
  await waitFor(() => api.state.runHistory.has(ALERT_ID) && api.state.alerts.length === 1);
  await waitFor(() => elements.get("#detailPanel").innerHTML.includes(`data-history-run="${RUN_OK}"`));
  return { api, elements, requests, panel: elements.get("#detailPanel") };
}

test("frontend opens historical runs, renders raw evidence, separates retrieval and citations, and gates failed output", async () => {
  const { api, elements, requests } = await setupFrontend();
  const initialHtml = elements.get("#detailPanel").innerHTML;
  assert.match(initialHtml, /data-history-run="RUN-OLD-OK"/);
  assert.match(initialHtml, /data-history-run="RUN-OLD-FAIL"/);
  assert.match(elements.get("#alertList").innerHTML, /engine-badge/);

  const before = requests.length;
  await api.openRunHistory(ALERT_ID, RUN_OK);
  const replayRequests = requests.slice(before);
  assert.deepEqual(replayRequests.map((item) => `${item.method} ${item.url}`), [
    `GET /api/python/runs/${RUN_OK}`
  ]);
  let detailHtml = elements.get("#detailPanel").innerHTML;
  assert.match(detailHtml, /历史回放/);
  assert.match(detailHtml, /RAW-SNAPSHOT-WINWORD-line-1/);
  assert.match(detailHtml, /检索结果（工具返回，不一定是最终引用）/);
  assert.match(detailHtml, /最终引用（output\.citation_ids）/);
  assert.match(detailHtml, /最终已引用/);
  assert.match(detailHtml, /ID 合法/);
  assert.match(detailHtml, /证据与原始日志回放/);
  assert.match(detailHtml, /快照可展开/);
  assert.equal(api.displayedPythonRun(ALERT_ID).run_id, RUN_OK);

  await api.openRunHistory(ALERT_ID, RUN_FAIL);
  detailHtml = elements.get("#detailPanel").innerHTML;
  assert.match(detailHtml, /未校验：没有可用结论/);
  assert.match(detailHtml, /retry-investigation/);
  assert.match(detailHtml, /重试调查/);
  assert.match(detailHtml, /确认 Agent 结论（不可用）/);
  assert.match(detailHtml, /disabled/);
  assert.doesNotMatch(detailHtml, /class="verdict-banner/);
  assert.doesNotMatch(detailHtml, /class="action-item"/);
  assert.deepEqual(
    requests.slice(-1).map((item) => `${item.method} ${item.url}`),
    [`GET /api/python/runs/${RUN_FAIL}`]
  );
  assert.equal(requests.some((item) => item.url === "/api/investigate"), false);

  // Switching back to the first run replays its own snapshot and review-free output.
  await api.openRunHistory(ALERT_ID, RUN_OK);
  detailHtml = elements.get("#detailPanel").innerHTML;
  assert.match(detailHtml, /RAW-SNAPSHOT-WINWORD-line-1/);
  assert.doesNotMatch(detailHtml, /未校验：没有可用结论/);
  assert.equal(api.displayedPythonRun(ALERT_ID).run_id, RUN_OK);
});

test("repeat investigation from result and replay respects the selected provider and displays the new run", async () => {
  let count = 0;
  const { api, panel, requests } = await setupFrontend((url, method, body) => {
    if (method === "POST" && url === "/api/investigate") {
      return jsonResponse({ ...successfulRun(), run_id: "RUN-" + ++count, provider: JSON.parse(body).provider });
    }
  });
  const click = (className) => panel.listeners.click({
    target: { closest: (selector) => selector === className ? { dataset: { alertId: ALERT_ID } } : null }
  });
  await api.investigate(ALERT_ID);
  assert.match(panel.innerHTML, /id="pythonProvider"/);
  assert.match(panel.innerHTML, /class="button button-primary investigate"[^>]*>再次调查/);
  click(".investigate");
  await waitFor(() => !api.state.isInvestigating);
  assert.equal(api.displayedPythonRun(ALERT_ID).run_id, "RUN-2");
  await api.openRunHistory(ALERT_ID, RUN_OK);
  assert.match(panel.innerHTML, /再次调查/);
  panel.listeners.change({ target: { id: "pythonProvider", value: "live" } });
  click(".investigate");
  await waitFor(() => !api.state.isInvestigating);
  assert.equal(api.displayedPythonRun(ALERT_ID).run_id, "RUN-3");
  const providers = requests.filter((r) => r.url === "/api/investigate").map((r) => JSON.parse(r.body).provider);
  assert.deepEqual(providers, ["offline", "offline", "live"]);
});

test("most recent click wins, stale replies and mismatched run IDs cannot replace displayed evidence", async () => {
  const pending = new Map();
  const { api, requests, panel } = await setupFrontend((url) => {
    if (url.startsWith("/api/python/runs/")) {
      return new Promise((resolve) => pending.set(url.split("/").pop(), resolve));
    }
  });
  api.state.pythonRuns.set(ALERT_ID, successfulRun());
  const first = api.openRunHistory(ALERT_ID, RUN_OK);
  const second = api.openRunHistory(ALERT_ID, RUN_FAIL);
  panel.querySelector = () => ({ dataset: { reviewDecision: "confirm_agent" } });
  await api.saveAnalystReview();
  panel.listeners.click({ target: { closest: (s) => s === ".export-report" ? {} : null } });
  assert.ok(!requests.some((item) => item.method === "POST"));
  pending.get(RUN_FAIL)(jsonResponse(failedRun()));
  await second;
  pending.get(RUN_OK)(jsonResponse(successfulRun()));
  await first;
  assert.equal(api.displayedPythonRun(ALERT_ID).run_id, RUN_FAIL);
  const wrongId = api.openRunHistory(ALERT_ID, "RUN-OTHER");
  pending.get("RUN-OTHER")(jsonResponse(successfulRun()));
  await wrongId;
  assert.equal(api.displayedPythonRun(ALERT_ID).run_id, RUN_FAIL);
  assert.equal(api.state.pendingReplay, null);
});

test("review submission protects the selected run, locks duplicate writes and rejects a mismatched response", async () => {
  let finish;
  const { api, panel, requests } = await setupFrontend((url) => {
    if (url.endsWith("/disposition")) return new Promise((resolve) => { finish = resolve; });
  });
  await api.openRunHistory(ALERT_ID, RUN_OK);
  panel.querySelector = (selector) => selector.includes("review-decision")
    ? { dataset: { reviewDecision: "confirm_agent" } } : null;
  const saving = api.saveAnalystReview();
  await api.saveAnalystReview();
  await api.openRunHistory(ALERT_ID, RUN_FAIL);
  assert.equal(requests.filter((r) => r.method === "POST").length, 1);
  assert.equal(requests.at(-1).url, `/api/python/runs/${RUN_OK}/disposition`);
  finish(jsonResponse(failedRun()));
  await saving;
  assert.equal(api.displayedPythonRun(ALERT_ID).run_id, RUN_OK);
  assert.equal(api.displayedPythonRun(ALERT_ID).review, null);
  const retry = api.saveAnalystReview();
  finish(jsonResponse({ ...successfulRun(), review: { run_id: RUN_OK, decision: "confirm_agent", reviewer: "analyst-a" } }));
  await retry;
  assert.equal(api.displayedPythonRun(ALERT_ID).review.run_id, RUN_OK);
  assert.equal(api.state.savingReview, false);
});

test("queue and report prioritize review or failure status over an unvalidated model verdict", async () => {
  const { api, elements, panel } = await setupFrontend();
  const queue = elements.get("#alertList");
  assert.doesNotMatch(queue.innerHTML, /未调查/);
  const pending = successfulRun();
  pending.status = "needs_review";
  pending.output.verdict = "benign";
  pending.checks.fact_status = "conflicted";
  api.state.pythonRuns.set(ALERT_ID, pending);
  api.renderQueue();
  api.renderDetail();
  assert.match(queue.innerHTML, /待人工复核/);
  assert.match(panel.innerHTML, /结论待人工复核/);
  assert.doesNotMatch(panel.innerHTML, /判定为误报|verdict-banner safe/);
  api.state.pythonRuns.set(ALERT_ID, { ...failedRun(), output: pending.output });
  api.renderQueue();
  api.renderDetail();
  assert.match(queue.innerHTML, /未校验/);
  assert.match(panel.innerHTML, /确认 Agent 结论（不可用）/);
});
