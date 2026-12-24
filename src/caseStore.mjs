import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import path from "node:path";

export class CaseStore {
  constructor(filePath) {
    this.filePath = filePath;
    this.cases = new Map();
    this.writeQueue = Promise.resolve();
  }

  async load() {
    if (!this.filePath) return;

    try {
      const raw = await readFile(this.filePath, "utf8");
      const parsed = JSON.parse(raw);
      const storedCases = Array.isArray(parsed) ? parsed : parsed.cases;

      if (!Array.isArray(storedCases)) {
        throw new Error("案例存储必须包含 cases 数组");
      }

      for (const report of storedCases) {
        if (
          typeof report?.alertId === "string" &&
          typeof report?.caseId === "string"
        ) {
          this.cases.set(report.alertId, report);
        }
      }
    } catch (error) {
      if (error.code === "ENOENT") return;
      throw new Error(`载入案例存储失败：${error.message}`, {
        cause: error
      });
    }
  }

  list() {
    return [...this.cases.values()];
  }

  get(alertId) {
    return this.cases.get(alertId) ?? null;
  }

  async set(alertId, report) {
    this.cases.set(alertId, report);
    await this.persist();
    return report;
  }

  async clear() {
    this.cases.clear();
    await this.persist();
  }

  async persist() {
    if (!this.filePath) return;

    const snapshot = JSON.stringify(
      {
        version: 1,
        cases: this.list()
      },
      null,
      2
    );

    const directory = path.dirname(this.filePath);
    const temporaryPath = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;

    const operation = this.writeQueue
      .catch(() => {})
      .then(async () => {
        await mkdir(directory, { recursive: true });
        await writeFile(temporaryPath, snapshot, "utf8");
        await rename(temporaryPath, this.filePath);
      });

    this.writeQueue = operation;
    return operation;
  }
}
