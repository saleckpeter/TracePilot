import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { createAppServer } from "../src/server.mjs";

function listen(server) {
  return new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
}

function close(server) {
  return new Promise((resolve) => server.close(resolve));
}

test("run detail proxy forwards GET and preserves review conflict errors", async (t) => {
  const requests = [];
  const upstream = http.createServer((request, response) => {
    requests.push({ method: request.method, url: request.url });
    if (request.method === "GET" && request.url === "/v1/runs/RUN-1") {
      const body = JSON.stringify({
        run_id: "RUN-1",
        alert_id: "ALT-PY-001",
        status: "needs_review",
        output: { verdict: "benign" },
        evidence_snapshots: [{ evidence_id: "EV-1", raw: "event raw log" }],
        missing_evidence_snapshot_ids: [],
        retrieval_hits: [{ chunk_id: "KB-1", cited_in_final: true }],
        review: { run_id: "RUN-1", decision: "escalate", reviewer: "a" }
      });
      response.writeHead(200, { "content-type": "application/json" });
      response.end(body);
      return;
    }
    if (request.method === "GET" && request.url === "/v1/runs/RUN-missing") {
      response.writeHead(404, { "content-type": "application/json" });
      response.end(JSON.stringify({ detail: "Unknown run_id: RUN-missing" }));
      return;
    }
    if (
      request.method === "POST" &&
      request.url === "/v1/runs/RUN-1/disposition"
    ) {
      response.writeHead(409, { "content-type": "application/json" });
      response.end(JSON.stringify({ detail: "Cannot confirm_agent for a run without a validated output" }));
      return;
    }
    response.writeHead(404, { "content-type": "application/json" });
    response.end(JSON.stringify({ detail: "not found" }));
  });
  await listen(upstream);
  t.after(() => close(upstream));
  const upstreamAddress = upstream.address();

  const server = await createAppServer({
    caseStorePath: null,
    pythonApiUrl: `http://127.0.0.1:${upstreamAddress.port}`
  });
  await listen(server);
  t.after(() => close(server));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  const replay = await fetch(`${baseUrl}/api/python/runs/RUN-1`);
  assert.equal(replay.status, 200);
  const payload = await replay.json();
  assert.equal(payload.run_id, "RUN-1");
  assert.equal(payload.review.run_id, "RUN-1");
  assert.equal(payload.evidence_snapshots[0].raw, "event raw log");
  assert.equal(payload.retrieval_hits[0].chunk_id, "KB-1");
  assert.deepEqual(requests, [{ method: "GET", url: "/v1/runs/RUN-1" }]);
  assert.equal(requests.some((item) => item.url === "/v1/triage"), false);

  const missing = await fetch(`${baseUrl}/api/python/runs/RUN-missing`);
  assert.equal(missing.status, 404);
  assert.match((await missing.json()).error, /Unknown run_id/);

  const conflict = await fetch(`${baseUrl}/api/python/runs/RUN-1/disposition`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ decision: "confirm_agent", reviewer: "analyst-01" })
  });
  assert.equal(conflict.status, 409);
  assert.match((await conflict.json()).error, /Cannot confirm_agent/);
  assert.equal(requests.some((item) => item.url === "/v1/triage"), false);
});
