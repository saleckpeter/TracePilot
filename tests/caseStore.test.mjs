import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { CaseStore } from "../src/caseStore.mjs";

function sampleReport(alertId, caseId) {
  return {
    alertId,
    caseId,
    verdict: "malicious",
    riskScore: 88
  };
}

test("case store persists, reloads and clears reports", async (t) => {
  const directory = await mkdtemp(
    path.join(os.tmpdir(), "tracepilot-store-")
  );
  t.after(() => rm(directory, { recursive: true, force: true }));

  const filePath = path.join(directory, "cases.json");
  const firstStore = new CaseStore(filePath);
  await firstStore.load();

  await Promise.all([
    firstStore.set(
      "ALT-TEST-1",
      sampleReport("ALT-TEST-1", "CASE-TEST-1")
    ),
    firstStore.set(
      "ALT-TEST-2",
      sampleReport("ALT-TEST-2", "CASE-TEST-2")
    )
  ]);

  const secondStore = new CaseStore(filePath);
  await secondStore.load();

  assert.equal(secondStore.list().length, 2);
  assert.equal(
    secondStore.get("ALT-TEST-1")?.caseId,
    "CASE-TEST-1"
  );
  assert.equal(
    secondStore.get("ALT-TEST-2")?.caseId,
    "CASE-TEST-2"
  );

  const rawFile = JSON.parse(await readFile(filePath, "utf8"));
  assert.equal(rawFile.version, 1);
  assert.equal(rawFile.cases.length, 2);

  await secondStore.clear();

  const thirdStore = new CaseStore(filePath);
  await thirdStore.load();
  assert.equal(thirdStore.list().length, 0);
});
