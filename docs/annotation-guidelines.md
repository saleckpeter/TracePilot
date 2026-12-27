# 独立标注与复核

[回到评测说明](experiments.md) · [数据类型和状态转换](../python/tracepilot_agent/annotation.py)

## 交给复核者的材料

用 `export_blind_review_packet` 为两名复核者分别生成材料。复核者只看案例事实、可用证据和手册。隐藏既有预测、草案标签、样本对关系和他人意见。已被用来调整判定规则的案例归入开发集。保留原事件 ID 和原始时区，记录缺失字段，不自行补齐未知的授权或信誉。

| 结论 | 需要满足的条件 |
| --- | --- |
| `benign` | 有具体证据解释核心疑点和必要前提，且没有未解决的反证 |
| `suspicious` | 证据不足、关键字段缺失或不同来源冲突，仍需进一步调查 |
| `malicious` | 关键证据相互印证并支持恶意行为判断 |

逐条说明理由和关键证据。只把确实能支持判断的手册片段列入 `acceptable_citations`，没有合适片段时留空。下方为格式示例。

```json
{
  "dataset_id": "example-v1",
  "reviewer_slot": "A",
  "records": [
    {
      "case_id": "EXAMPLE-01",
      "expected_verdict": "suspicious",
      "label_reason": "仅有备份任务的授权记录，无法核实本次传输的目标和敏感内容检查结果。",
      "key_evidence_ids": ["EV-01"],
      "acceptable_citations": [],
      "evidence_sufficiency": "insufficient",
      "review_status": "reviewed",
      "reviewer": "example-reviewer"
    }
  ]
}
```

## 交给组织者的记录

1. 冻结输入和来源摘要。保持同一事件链、同一对照组及近似重复案例在同一集合。核实可公开范围，不将私人记录或答案包提交到公开仓库。
2. 两人独立提交后用 `merge_review_submissions` 合并。逐条检查分歧、缺失证据与同 ID 冲突，争议提交仲裁。保留原始意见和版本历史。
3. 两人意见一致也不会自动批准。由具名人员用 `transition_label` 明确确认，保留 `approve` 或 `adjudicate` 历史。模型建议只进入草案。
4. 正式分类只统计已人工确认的 `approved` 记录。报告各状态数量、排除原因和正式评分分母。无合格标签时保留执行、引用、延迟和用量统计。
5. 在查看留出集预测前冻结待测提交和评测配置。需要纠正错标时保留更改理由、旧标签与新版本，另行报告变动。
