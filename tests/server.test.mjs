import test from "node:test";
import assert from "node:assert/strict";
import { createAppServer } from "../src/server.mjs";

test("HTTP API investigates an alert and returns queue state", async (t) => {
  const server = await createAppServer({ caseStorePath: null });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));

  const address = server.address();
  const baseUrl = `http://127.0.0.1:${address.port}`;

  const health = await fetch(`${baseUrl}/api/health`);
  assert.equal(health.status, 200);
  assert.equal((await health.json()).status, "ok");

  const result = await fetch(`${baseUrl}/api/investigate`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ alertId: "ALT-2026-1042" })
  });
  assert.equal(result.status, 200);
  const report = await result.json();
  assert.equal(report.verdict, "malicious");

  const caseResponse = await fetch(
    `${baseUrl}/api/cases/${report.caseId}`
  );
  assert.equal(caseResponse.status, 200);

  const persistedReport = await caseResponse.json();
  assert.equal(persistedReport.alertId, "ALT-2026-1042");
  assert.equal(persistedReport.riskBreakdown.cappedScore, 99);

  const queue = await fetch(`${baseUrl}/api/alerts`);
  const payload = await queue.json();
  const alert = payload.alerts.find((item) => item.id === "ALT-2026-1042");
  assert.equal(alert.investigated, true);
  assert.equal(alert.verdict, "malicious");
});

test("analyst disposition is recorded and validated", async (t) => {
  const server =  await createAppServer({ caseStorePath: null });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));

  const address = server.address();
  const baseUrl = `http://127.0.0.1:${address.port}`;

  await fetch(`${baseUrl}/api/investigate`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ alertId: "ALT-2026-1042" })
  });

  const response = await fetch(
    `${baseUrl}/api/cases/CASE-2026-1042/disposition`,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        decision: "confirm_agent",
        note: "已核对终端和邮件日志，确认进入应急流程。",
        reviewer: "analyst-01"
      })
    }
  );

  assert.equal(response.status, 200);
  const updated = await response.json();
  assert.equal(updated.analystReview.decision, "confirm_agent");
  assert.equal(updated.analystReview.reviewer, "analyst-01");
  assert.equal(
    updated.analystReview.note,
    "已核对终端和邮件日志，确认进入应急流程。"
  );
  assert.ok(
    Number.isFinite(Date.parse(updated.analystReview.reviewedAt))
  );

  const invalidResponse = await fetch(
    `${baseUrl}/api/cases/CASE-2026-1042/disposition`,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        decision: "arbitrary_value",
        reviewer: "analyst-01"
      })
    }
  );

  assert.equal(invalidResponse.status, 400);
});
