import http from "node:http";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { investigateAlert } from "./agent.mjs";
import { alerts } from "./data.mjs";
import { CaseStore } from "./caseStore.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const publicDir = path.resolve(__dirname, "../public");
const defaultCaseStorePath =
  process.env.CASE_STORE_PATH ??
  path.resolve(__dirname, "../data/cases.json");
const pythonApiUrl =
  process.env.TRACEPILOT_PYTHON_URL ?? "http://127.0.0.1:8001";
const pythonTimeoutMs = Number(
  process.env.TRACEPILOT_PYTHON_TIMEOUT_MS ?? 180_000
);

async function callPython(pathname, options = {}, apiBaseUrl = pythonApiUrl) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), pythonTimeoutMs);

  try {
    const response = await fetch(`${apiBaseUrl}${pathname}`, {
      ...options,
      headers: {
        "content-type": "application/json",
        ...(options.headers ?? {})
      },
      signal: controller.signal
    });
    const payload = await response.json().catch(() => ({}));

    if (!response.ok) {
      const detail = payload.detail ?? payload.error ?? "Python Agent 请求失败";
      const error = new Error(
        typeof detail === "string" ? detail : JSON.stringify(detail)
      );
      error.statusCode = response.status >= 400 && response.status < 500 ? response.status : 502;
      throw error;
    }
    return payload;
  } catch (error) {
    if (error.statusCode) throw error;
    const wrapped = new Error(
      `无法连接 Python Agent 服务（${apiBaseUrl}）：${error.message}`
    );
    wrapped.statusCode = 503;
    throw wrapped;
  } finally {
    clearTimeout(timer);
  }
}

const mimeTypes = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml"
};

function sendJson(response, statusCode, payload) {
  const body = JSON.stringify(payload, null, 2);
  response.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    "Cache-Control": "no-store"
  });
  response.end(body);
}

async function readJsonBody(request) {
  const chunks = [];
  let size = 0;

  for await (const chunk of request) {
    size += chunk.length;
    if (size > 100_000) throw new Error("请求体超过 100 KB");
    chunks.push(chunk);
  }

  if (chunks.length === 0) return {};
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

function publicAlert(alert, investigation) {
  return {
    ...alert,
    investigated: Boolean(investigation),
    verdict: investigation?.verdict ?? null,
    riskScore: investigation?.riskScore ?? null
  };
}

export async function createAppServer({
  caseStorePath = defaultCaseStorePath,
  pythonApiUrl: pythonBaseUrl = pythonApiUrl
} = {}) {
  const caseStore = new CaseStore(caseStorePath);
  await caseStore.load();
  const callPythonProxy = (pathname, options = {}) =>
    callPython(pathname, options, pythonBaseUrl);

  return http.createServer(async (request, response) => {
    const requestUrl = new URL(request.url ?? "/", "http://localhost");

    response.setHeader("X-Content-Type-Options", "nosniff");
    response.setHeader("X-Frame-Options", "DENY");
    response.setHeader("Referrer-Policy", "no-referrer");

    try {
      if (requestUrl.pathname === "/api/health" && request.method === "GET") {
        return sendJson(response, 200, {
          status: "ok",
          service: "tracepilot",
          investigatedCases: caseStore.list().length,
          timestamp: new Date().toISOString()
        });
      }

      if (requestUrl.pathname === "/api/alerts" && request.method === "GET") {
        return sendJson(response, 200, {
          alerts: alerts.map((alert) =>
            publicAlert(alert, caseStore.get(alert.id))
          )
        });
      }

      if (requestUrl.pathname === "/api/cases" && request.method === "GET") {
        return sendJson(response, 200, {
          cases: caseStore.list()
        });
      }

      if (requestUrl.pathname === "/api/investigate" && request.method === "POST") {
        const body = await readJsonBody(request);
        if (!body.alertId) {
          return sendJson(response, 400, { error: "缺少 alertId" });
        }

        if (body.engine === "python") {
          const result = await callPythonProxy("/v1/triage", {
            method: "POST",
            body: JSON.stringify({
              alert_id: body.alertId,
              provider: body.provider ?? null,
              use_rag: body.useRag !== false
            })
          });
          return sendJson(response, 200, { ...result, engine: "python" });
        }

        let result;
        try {
          result = investigateAlert(body.alertId);
        } catch (error) {
          if (error.message.startsWith("未找到告警")) {
            return sendJson(response, 404, { error: error.message });
          }
          throw error;
        }

        await caseStore.set(body.alertId, result);
        return sendJson(response, 200, { ...result, engine: "rules" });
      }

      if (requestUrl.pathname === "/api/python/health" && request.method === "GET") {
        try {
          const payload = await callPythonProxy("/health");
          return sendJson(response, 200, { ...payload, available: true });
        } catch (error) {
          return sendJson(response, 200, {
            available: false,
            error: error.message
          });
        }
      }

      if (requestUrl.pathname === "/api/python/alerts" && request.method === "GET") {
        const payload = await callPythonProxy("/v1/alerts");
        return sendJson(response, 200, payload);
      }

      const pythonRunsMatch = requestUrl.pathname.match(
        /^\/api\/python\/alerts\/([^/]+)\/runs$/
      );
      if (pythonRunsMatch && request.method === "GET") {
        const alertId = decodeURIComponent(pythonRunsMatch[1]);
        const payload = await callPythonProxy(
          `/v1/alerts/${encodeURIComponent(alertId)}/runs`
        );
        return sendJson(response, 200, payload);
      }

      const pythonRunMatch = requestUrl.pathname.match(
        /^\/api\/python\/runs\/([^/]+)$/
      );
      if (pythonRunMatch && request.method === "GET") {
        const runId = decodeURIComponent(pythonRunMatch[1]);
        const payload = await callPythonProxy(
          `/v1/runs/${encodeURIComponent(runId)}`
        );
        return sendJson(response, 200, payload);
      }

      const pythonReviewMatch = requestUrl.pathname.match(
        /^\/api\/python\/runs\/([^/]+)\/disposition$/
      );
      if (pythonReviewMatch && request.method === "POST") {
        const runId = decodeURIComponent(pythonReviewMatch[1]);
        const body = await readJsonBody(request);
        const payload = await callPythonProxy(
          `/v1/runs/${encodeURIComponent(runId)}/disposition`,
          { method: "POST", body: JSON.stringify(body) }
        );
        return sendJson(response, 200, payload);
      }

      if (requestUrl.pathname === "/api/reset" && request.method === "POST") {
        await caseStore.clear();
        return sendJson(response, 200, { status: "reset" });
      }

      const dispositionMatch = requestUrl.pathname.match(
        /^\/api\/cases\/([^/]+)\/disposition$/
      );

      if (dispositionMatch && request.method === "POST") {
        const caseId = decodeURIComponent(dispositionMatch[1]);
        const body = await readJsonBody(request);
        const allowedDecisions = new Set([
          "confirm_agent",
          "mark_benign",
          "escalate"
        ]);

        if (!body || typeof body !== "object") {
          return sendJson(response, 400, { error: "请求体必须是 JSON 对象" });
       }

       if (!allowedDecisions.has(body.decision)) {
          return sendJson(response, 400, {
            error: "decision 必须是 confirm_agent、mark_benign 或 escalate"
         });
       }

        const note = String(body.note ?? "").trim();
        const reviewer = String(body.reviewer ?? "analyst").trim();

       if (note.length > 2000) {
         return sendJson(response, 400, { error: "复核备注不能超过 2000 个字符" });
        }

        if (!reviewer || reviewer.length > 64) {
          return sendJson(response, 400, {
           error: "reviewer 必须为 1–64 个字符"
          });
       }

        const report = caseStore
         .list()
          .find((item) => item.caseId === caseId);

        if (!report) {
         return sendJson(response, 404, { error: "未找到案例" });
        }

        const alertId = report.alertId;
        const updatedReport = {
         ...report,
         analystReview: {
           decision: body.decision,
           note,
           reviewer,
           reviewedAt: new Date().toISOString()
          }
       };

       await caseStore.set(alertId, updatedReport);
       return sendJson(response, 200, updatedReport);
      }

      const caseMatch = requestUrl.pathname.match(/^\/api\/cases\/([^/]+)$/);
      if (caseMatch && request.method === "GET") {
        const caseId = decodeURIComponent(caseMatch[1]);
        const result = 	caseStore
          .list()
          .find((item) => item.caseId === caseId);
        if (!result) return sendJson(response, 404, { error: "未找到案例" });
        return sendJson(response, 200, result);
      }

      if (requestUrl.pathname.startsWith("/api/")) {
        return sendJson(response, 404, { error: "接口不存在" });
      }

      const requestedPath =
        requestUrl.pathname === "/" ? "index.html" : requestUrl.pathname.slice(1);
      const filePath = path.resolve(publicDir, requestedPath);

      if (!filePath.startsWith(`${publicDir}${path.sep}`)) {
        return sendJson(response, 403, { error: "禁止访问" });
      }

      const content = await readFile(filePath);
      response.writeHead(200, {
        "Content-Type":
          mimeTypes[path.extname(filePath)] ?? "application/octet-stream",
        "Content-Length": content.length
      });
      return response.end(content);
    } catch (error) {
      if (error.code === "ENOENT") {
        return sendJson(response, 404, { error: "资源不存在" });
      }
      if (error.statusCode) {
        return sendJson(response, error.statusCode, { error: error.message });
      }
      console.error(error);
      return sendJson(response, 500, { error: "服务器内部错误" });
    }
  });
}

const isMain =
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isMain) {
  const host = process.env.HOST ?? "127.0.0.1";
  const port = Number(process.env.PORT ?? 3000);
  const server =  await createAppServer();

  server.listen(port, host, () => {
    console.log(`\nTracePilot 已启动：http://${host}:${port}\n`);
  });
}
