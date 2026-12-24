"""Query-language and ranking regressions independent of the original benchmark."""
from types import SimpleNamespace

import pytest

from tracepilot_agent.rag import SecurityKnowledgeBase
from tracepilot_agent.retrieval_evaluation import _score_query
from tracepilot_agent.replay import build_evidence_snapshots


ZH_OUT_OF_DOMAIN = [
    "做酸面包的发酵时间和烤箱温度是多少？",
    "这周末的英超联赛积分榜",
    "如何更换自行车刹车线？",
    "植物叶绿素参与的光合作用光反应",
    "个人所得税年度退税截止日是哪天？",
    "东京地铁线路图和旅游通票",
    "Rust 的借用检查器与所有权教程",
    "黄油巧克力曲奇的配方"
]


def test_chinese_out_of_domain_queries_do_not_match_single_characters():
    kb = SecurityKnowledgeBase()
    for query in ZH_OUT_OF_DOMAIN:
        assert not kb.search(query), query
    for query in ("登录", "企业 VPN", "如何调查账号接管风险", "敏感内容上传"):
        assert kb.search(query), query


def test_answer_ranked_fourth_does_not_count_as_hit_at_three():
    query = dict(id="R", language="zh", category="answerable",
                 query="登录", acceptable_chunk_ids=["KB-4"])
    hits = [SimpleNamespace(chunk_id=f"KB-{i}", score=1 / i) for i in range(1, 5)]
    result = _score_query(query, hits)
    assert result["hit_at_3"] is False and result["reciprocal_rank"] == 0


@pytest.mark.parametrize("origin", [{"alert": {"id": "other"}}, {"alert_id": "other"}])
def test_replay_excludes_conflicting_recorded_origins(origin):
    run = {
        "alert_id": "current",
        "tool_calls": [{"id": "t", "name": "search_telemetry", "args": {"alert_id": "current"}}],
        "tool_messages": [{"tool_call_id": "t", "tool_name": "search_telemetry",
                           "result": {**origin, "events": [{"id": "EV-OTHER", "raw": "other"}]}}],
    }
    assert build_evidence_snapshots(run) == []
