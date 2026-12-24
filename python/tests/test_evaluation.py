from __future__ import annotations

from tracepilot_agent.evaluation import comparison_markdown, run_comparison


def test_four_way_offline_evaluation_contains_required_systems() -> None:
    report = run_comparison(provider="offline", limit=4, use_rag=True)

    assert report["metadata"]["evaluation_kind"] == "offline_pipeline_validation"
    assert report["metadata"]["case_count"] == 4
    assert set(report["systems"]) == {
        "deterministic_baseline",
        "alert_only",
        "agent_tools_only",
        "agent_rag",
    }
    assert all(
        payload["metrics"]["successful_runs"] == 4
        for payload in report["systems"].values()
    )

    baseline = report["systems"]["deterministic_baseline"]["metrics"]
    agent = report["systems"]["agent_rag"]["metrics"]
    tools_only = report["systems"]["agent_tools_only"]["metrics"]
    assert baseline["citation_coverage"] == 0
    assert agent["citation_coverage"] == 1
    assert agent["citation_validity"] == 1
    assert agent["average_tool_calls"] == 3
    assert tools_only["average_tool_calls"] == 2
    assert tools_only["citation_coverage"] == 0
    assert agent["failure_rate"] == 0
    assert agent["overall_accuracy"] == agent["conditional_accuracy"]


def test_markdown_report_is_readable_and_marks_offline_mode() -> None:
    report = run_comparison(provider="offline", limit=2, use_rag=True)
    markdown = comparison_markdown(report)

    assert "# TracePilot Evaluation Report" in markdown
    assert "offline pipeline validation" in markdown
    assert "Tools + cited RAG" in markdown
    assert "Tools, no RAG" in markdown
    assert "Overall Acc" in markdown
    assert "ALT-PY-001" in markdown


def test_failed_runs_are_counted_as_wrong_answers() -> None:
    from tracepilot_agent.evaluation import summarize_runs

    class Case:
        class ground_truth:
            verdict = "malicious"

    runs = [
        {
            "alert_id": "A",
            "status": "execution_failed",
            "output": None,
            "tool_calls": [],
            "citation_validation": {"valid_citation_ids": []},
            "latency_ms": 0,
        },
        {
            "alert_id": "B",
            "status": "ok",
            "output": {
                "verdict": "malicious",
                "evidence_ids": ["EV-1"],
                "citation_ids": ["KB-1"],
            },
            "tool_calls": [{"name": "search_telemetry"}],
            "citation_validation": {"valid_citation_ids": ["KB-1"]},
            "latency_ms": 10,
        },
    ]
    metrics = summarize_runs(runs, {"A": Case(), "B": Case()})

    assert metrics["cases"] == 2
    assert metrics["failures"] == 1
    assert metrics["failure_rate"] == 0.5
    assert metrics["overall_accuracy"] == 0.5
    assert metrics["conditional_accuracy"] == 1.0
    assert metrics["malicious_recall"] == 0.5
