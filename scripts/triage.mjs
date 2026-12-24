import { investigateAlert } from "../src/agent.mjs";
import { alerts, findAlert } from "../src/data.mjs";

const alertId = process.argv[2] ?? "ALT-2026-1042";
const alert = findAlert(alertId);

if (!alert) {
  console.error(`未找到告警：${alertId}`);
  console.error(`可选告警：${alerts.map((item) => item.id).join("、")}`);
  process.exitCode = 1;
} else {
  const report = investigateAlert(alertId);
  const confidence = `${Math.round(report.confidence * 100)}%`;

  console.log(`\n${alert.title}`);
  console.log("=".repeat(64));
  console.log(`告警：${report.alertId}    案例：${report.caseId}`);
  console.log(`结论：${report.verdict}    风险：${report.riskScore}/100    置信度：${confidence}`);
  console.log(`\n摘要\n${report.summary}`);
  console.log(`\n调查轨迹`);
  for (const step of report.trace) {
    console.log(`${String(step.step).padStart(2, "0")}. ${step.label}：${step.output}`);
  }
  console.log(`\n关键证据`);
  for (const item of report.evidence.slice(0, 8)) {
    console.log(`- [${item.id}] ${item.source}：${item.title}`);
  }
  console.log(`\n建议动作`);
  for (const action of report.recommendedActions) {
    console.log(`- ${action.priority} ${action.title}（${action.mode}）`);
  }
  console.log("");
}
