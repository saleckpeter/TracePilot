"""Offline end-to-end replay demo: real Uvicorn + Node servers, temp data inside project."""
from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / ".tmp" / "demo-replay"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def request(
    base: str, path: str, *, method: str = "GET", body: dict | None = None
) -> tuple[int, dict]:
    data = None if body is None else json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        base + path,
        data=data,
        method=method,
        headers={"content-type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        payload = json.loads(error.read().decode("utf-8") or "{}")
        return error.code, payload


class Stack:
    def __init__(self, *, db_path: Path, case_path: Path):
        self.db_path = db_path
        self.case_path = case_path
        self.python_port = free_port()
        self.node_port = free_port()
        while self.node_port == self.python_port:
            self.node_port = free_port()
        self.processes: list[subprocess.Popen] = []
        self.logs: list[object] = []
        self.python_base = f"http://127.0.0.1:{self.python_port}"
        self.node_base = f"http://127.0.0.1:{self.node_port}"

    def start(self) -> None:
        env = {
            **os.environ,
            "PYTHONPATH": str(ROOT / "python"),
            "PYTHONIOENCODING": "utf-8",
            "TRACEPILOT_DB_PATH": str(self.db_path),
            "TRACEPILOT_PROVIDER": "offline",
            "TRACEPILOT_API_KEY": "",
            "TRACEPILOT_MODEL": "",
            "OPENAI_API_KEY": "",
            "TRACEPILOT_BASE_URL": "",
            "LANGSMITH_TRACING": "false",
            "LANGCHAIN_TRACING_V2": "false",
            "CASE_STORE_PATH": str(self.case_path),
            "TRACEPILOT_PYTHON_URL": self.python_base,
            "PORT": str(self.node_port),
            "HOST": "127.0.0.1",
            "TEMP": str(ROOT / ".tmp"),
            "TMP": str(ROOT / ".tmp"),
        }
        python_log = (WORK / "uvicorn.log").open("ab")
        node_log = (WORK / "node.log").open("ab")
        self.logs.extend([python_log, node_log])
        self.processes.append(
            subprocess.Popen(
                [
                    sys.executable, "-m", "uvicorn", "tracepilot_agent.service:app",
                    "--host", "127.0.0.1", "--port", str(self.python_port),
                ],
                cwd=str(ROOT), env=env, stdout=python_log, stderr=subprocess.STDOUT,
            )
        )
        self._wait(self.python_base + "/health", label="python")
        self.processes.append(
            subprocess.Popen(
                ["node", "src/server.mjs"],
                cwd=str(ROOT), env=env, stdout=node_log, stderr=subprocess.STDOUT,
            )
        )
        self._wait(self.node_base + "/api/health", label="node")

    def _wait(self, url: str, *, label: str) -> None:
        deadline = time.time() + 20
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(url, timeout=2) as response:
                    if response.status == 200:
                        return
            except Exception:
                time.sleep(0.15)
        raise RuntimeError(f"{label} server did not become ready: {url}")

    def stop(self) -> None:
        for process in reversed(self.processes):
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
        for log in self.logs:
            log.close()
        self.processes.clear()
        self.logs.clear()


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    global WORK
    base = ROOT / ".tmp"
    base.mkdir(parents=True, exist_ok=True)
    WORK = Path(tempfile.mkdtemp(prefix="demo-replay-", dir=base))
    db_path = WORK / "replay.db"
    case_path = WORK / "cases.json"
    alert_id = "ALT-PY-001"
    first_stack = Stack(db_path=db_path, case_path=case_path)
    try:
        first_stack.start()
        status, first = request(
            first_stack.node_base, "/api/investigate", method="POST",
            body={"alertId": alert_id, "engine": "python", "provider": "offline"},
        )
        assert status == 200, first
        status, second = request(
            first_stack.node_base, "/api/investigate", method="POST",
            body={"alertId": alert_id, "engine": "python", "provider": "offline"},
        )
        assert status == 200, second
        assert first["run_id"] != second["run_id"]
        first_run = first["run_id"]
        second_run = second["run_id"]

        status, first_detail = request(
            first_stack.node_base, f"/api/python/runs/{first_run}"
        )
        assert status == 200, first_detail
        assert first_detail["evidence_snapshots"]
        assert any(item["raw"] for item in first_detail["evidence_snapshots"])
        assert first_detail["retrieval_status"] == "matched"
        assert first_detail["retrieval_hits"]
        assert any(hit["cited_in_final"] for hit in first_detail["retrieval_hits"])
        assert first_detail["review"] is None
        status, updated = request(
            first_stack.node_base, f"/api/python/runs/{first_run}/disposition",
            method="POST", body={"decision": "confirm_agent", "note": "复核第一次运行", "reviewer": "demo-analyst"},
        )
        assert status == 200, updated
        assert updated["review"]["run_id"] == first_run
        status, second_detail = request(
            first_stack.node_base, f"/api/python/runs/{second_run}"
        )
        assert status == 200 and second_detail["review"] is None
        first_snapshot_before = json.dumps(first_detail["evidence_snapshots"], ensure_ascii=False, sort_keys=True)
    finally:
        first_stack.stop()

    restarted = Stack(db_path=db_path, case_path=case_path)
    try:
        restarted.start()
        status, health = request(restarted.node_base, "/api/python/health")
        assert status == 200 and health["run_count"] == 2, health
        status, replayed_first = request(
            restarted.node_base, f"/api/python/runs/{first_run}"
        )
        assert status == 200, replayed_first
        assert replayed_first["run_id"] == first_run
        assert replayed_first["review"]["run_id"] == first_run
        assert replayed_first["review"]["reviewer"] == "demo-analyst"
        assert replayed_first["review"]["note"] == "复核第一次运行"
        assert json.dumps(replayed_first["evidence_snapshots"], ensure_ascii=False, sort_keys=True) == first_snapshot_before
        status, replayed_second = request(
            restarted.node_base, f"/api/python/runs/{second_run}"
        )
        assert status == 200 and replayed_second["review"] is None
        status, history = request(
            restarted.node_base, f"/api/python/alerts/{alert_id}/runs"
        )
        assert status == 200 and len(history["runs"]) == 2
        by_id = {item["run_id"]: item for item in history["runs"]}
        assert by_id[first_run]["reviewed"] is True
        assert by_id[second_run]["reviewed"] is False
        (WORK / "export_first.json").write_text(
            json.dumps(replayed_first, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        status, health_after = request(restarted.node_base, "/api/python/health")
        assert status == 200 and health_after["run_count"] == 2, health_after
        print(json.dumps({
            "status": "ok",
            "first_run": first_run,
            "second_run": second_run,
            "evidence_snapshots_first": len(replayed_first["evidence_snapshots"]),
            "retrieval_hits_first": len(replayed_first["retrieval_hits"]),
            "first_reviewed": replayed_first["review"]["decision"],
            "second_review": replayed_second["review"],
            "run_count_after_replay": health_after["run_count"],
            "export_path": str(WORK / "export_first.json"),
        }, ensure_ascii=False, indent=2))
    finally:
        restarted.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
