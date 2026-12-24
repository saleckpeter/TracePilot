import test from "node:test";
import assert from "node:assert/strict";
import { investigateAlert, investigateAll } from "../src/agent.mjs";

test("endpoint investigation identifies confirmed malicious activity", () => {
  const report = investigateAlert("ALT-2026-1042");

  assert.equal(report.verdict, "malicious");
  assert.ok(report.riskScore >= 85);
  assert.ok(report.confidence >= 0.9);
  assert.ok(report.evidence.some((item) => item.id.startsWith("TI-")));
  assert.ok(report.trace.length >= 5);
  assert.ok(report.recommendedActions.some((action) => action.priority === "P0"));
});

test("corporate VPN context closes impossible travel as benign", () => {
  const report = investigateAlert("ALT-2026-1039");

  assert.equal(report.verdict, "benign");
  assert.equal(report.riskLevel, "low");
  assert.ok(report.summary.includes("VPN"));
  assert.ok(report.recommendedActions.every((action) => action.mode !== "human_approval"));
});

test("legacy authentication after password spray is treated as takeover", () => {
  const report = investigateAlert("ALT-2026-1031");

  assert.equal(report.verdict, "malicious");
  assert.ok(report.techniques.some((item) => item.id === "T1110.003"));
  assert.ok(
    report.recommendedActions.some((action) => action.title.includes("撤销"))
  );
});

test("approved backup transfer is classified as benign", () => {
  const report = investigateAlert("ALT-2026-1026");

  assert.equal(report.verdict, "benign");
  assert.ok(report.summary.includes("DLP"));
});

test("all demo alerts produce a complete report", () => {
  const reports = investigateAll();
  assert.equal(reports.length, 4);

  for (const report of reports) {
    assert.ok(report.summary);
    assert.ok(report.impact);
    assert.ok(report.attackPath.length > 0);
    assert.ok(report.evidence.length > 0);
    assert.ok(report.recommendedActions.length > 0);
    assert.ok(report.trace.every((step) => step.status === "completed"));
  }
});

test("unknown alerts fail with a clear error", () => {
  assert.throws(() => investigateAlert("ALT-DOES-NOT-EXIST"), /未找到告警/);
});

test("risk breakdown reconciles with final score", () => {
  const report = investigateAlert("ALT-2026-1042");
  const factorTotal = report.riskBreakdown.factors.reduce(
    (total, factor) => total + factor.weight,
    0
  );

  assert.equal(report.riskBreakdown.rawScore, factorTotal);
  assert.equal(report.riskBreakdown.rawScore, 116);
  assert.equal(report.riskBreakdown.cappedScore, report.riskScore);
  assert.equal(report.riskScore, 99);
});
