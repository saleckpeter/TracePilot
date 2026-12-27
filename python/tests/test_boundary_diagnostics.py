from __future__ import annotations

from dataclasses import asdict
import json

from tracepilot_agent.boundary_diagnostics import (
    all_probes,
    markdown_table,
    run_all,
)


def test_boundary_diagnostics_cover_required_directions_and_record_gaps() -> None:
    results = run_all()
    ids = [item.id for item in results]
    assert len(ids) == len(set(ids)) >= 24
    categories = {item.category for item in results}
    assert categories == {
        "结构化事实缺失",
        "事实适用范围",
        "证据冲突",
        "引用可信度",
        "工具异常",
        "输入与去重",
    }
    for item in results:
        assert item.input_difference
        assert item.expected
        assert item.actual
        assert item.affected_module
        assert item.reproduction_command.startswith("python scripts/run_boundary_diagnostics.py --id ")
        assert item.status in {"met", "gap", "met_offline_only"}
        json.dumps(asdict(item), ensure_ascii=False)
    by_id = {item.id: item for item in results}
    for probe_id in ("EC-01", "EC-02"):
        assert by_id[probe_id].status == "met"
        assert "audit.status=conflicted" in by_id[probe_id].actual
        assert "_decide=suspicious" in by_id[probe_id].actual
    assert by_id["CI-04"].status == "met"
    assert "citation_domain_mismatch" in by_id["CI-04"].actual
    assert by_id["ID-03"].status == "met_offline_only"
    assert by_id["TE-03"].status == "met"
    assert "原始日志明确反驳" in by_id["EC-01"].expected
    markdown = markdown_table(results)
    assert "| 编号 | 类别 | 输入差异 | 期望行为 | 实际行为 | 状态 |" in markdown
    assert "EC-01" in markdown and not any(item.status == "gap" for item in results)
