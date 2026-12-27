"""Check the public, reduced historical record locally without loading model clients."""
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / "evaluations/deepseek-2026-12-25.json"
DATA = ROOT / "python/tracepilot_agent/data/contrastive_pairs"


def require(ok, detail):
    if not ok:
        raise ValueError(f"Archive mismatch: {detail}")


def check_usage(calls, saved, rates):
    require(len(calls) == saved["requests"] == saved["measured"], "request count")
    for field in ("input", "output", "cache_hit", "cache_miss", "total"):
        require(sum(c[field] for c in calls) == saved[field], field)
    cost = sum(saved[key] * Decimal(str(rate)) for key, rate in rates.items()) / 1_000_000
    require(cost == Decimal(str(saved["estimate_CNY_peak"])), "estimated CNY")
    return cost


def main():
    doc = json.loads(ARCHIVE.read_text(encoding="utf-8"))
    inputs = [*DATA.glob("*.json"), *(DATA.parents[1] / "knowledge").glob("*.md")]
    require({p.relative_to(ROOT).as_posix(): sha256(p.read_bytes()).hexdigest()
             for p in inputs} == doc["input_sha256"], "paired cases, labels or handbook")
    labels = json.loads((DATA / "labels.json").read_text(encoding="utf-8"))
    require(labels["label_status"] == doc["label_status"] == "draft_unreviewed", "label status")
    pairs = labels["pairs"]
    truth = {pair["alert_ids"][side]: pair["expected_verdicts"][side]
             for pair in pairs for side in ("base", "changed")}
    require(len(pairs) == doc["pair_count"] == 12 and len(truth) == doc["case_count"] == 24, "sample size")
    keys = {"deterministic_baseline", "alert_only", "agent_tools_only", "agent_rag"}
    require(set(doc["systems"]) == keys, "systems")
    rates = doc["price_cny_per_million"]
    require(rates == {"cache_hit": 0.04, "cache_miss": 2, "output": 8}, "historical rates")
    all_calls = []
    for name, group in doc["systems"].items():
        calls = []
        predicted = {}
        for row in group["runs"]:
            key = row["alert_id"]
            require(key in truth and key not in predicted and row["status"] == "ok", key)
            predicted[key] = row["verdict"]
            require(bool(row["requests"]) == (name != "deterministic_baseline"), name)
            for call in row["requests"]:
                require(call["cache_hit"] + call["cache_miss"] == call["input"], key)
                require(call["input"] + call["output"] == call["total"], key)
                calls.append(call)
        require(predicted.keys() == truth.keys(), name)
        correct = sum(predicted[k] == truth[k] for k in truth)
        both = sum(all(predicted[k] == truth[k] for k in p["alert_ids"].values()) for p in pairs)
        require((correct, both) == (group["correct"], group["both_correct"]), name)
        cost = check_usage(calls, group["usage"], rates)
        all_calls.extend(calls)
        print(f"{name}  {correct}/24  {both}/12 pairs  {len(calls)} requests  CNY {cost}")
    cost = check_usage(all_calls, doc["usage"], rates)
    print(f"Historical draft labels. {len(all_calls)} requests, {doc['usage']['total']} tokens, estimated CNY {cost}")


if __name__ == "__main__":
    main()
