"""Offline retrieval benchmark: raw BM25 vs zero-filter vs small bilingual glossary."""
from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from .rag import SecurityKnowledgeBase

PACKAGE_DIR = Path(__file__).resolve().parent
DEFAULT_RETRIEVAL_EVAL_PATH = PACKAGE_DIR / "data" / "retrieval_eval.json"

MODE_CONFIG = {
    "raw_bm25": {
        "expand_terms": False,
        "include_zero": True,
        "description": "Legacy BM25 top-k including zero-score placeholders.",
    },
    "zero_filtered": {
        "expand_terms": False,
        "include_zero": False,
        "description": "BM25 with non-positive scores removed; no match returns [].",
    },
    "glossary_expanded": {
        "expand_terms": True,
        "include_zero": False,
        "description": "Zero-filtered BM25 with bilingual glossary and Chinese token overlap checks.",
    },
}


def _safe_ratio(numerator: int, denominator: int) -> float:
    return round(numerator / denominator, 4) if denominator else 0.0


def _mean_reciprocal_rank(records: list[dict[str, Any]]) -> float:
    if not records:
        return 0.0
    return round(sum(float(record["reciprocal_rank"]) for record in records) / len(records), 4)


def load_retrieval_eval(path: str | Path = DEFAULT_RETRIEVAL_EVAL_PATH) -> dict[str, Any]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    queries = payload.get("queries")
    if not isinstance(queries, list):
        raise ValueError("Retrieval evaluation must contain a queries list")
    identifiers = [query.get("id") for query in queries]
    if len(identifiers) != len(set(identifiers)):
        raise ValueError("Retrieval evaluation query IDs must be unique")
    for query in queries:
        if query.get("category") not in {"answerable", "out_of_domain"}:
            raise ValueError(f"{query.get('id')}: invalid category")
        if query.get("language") not in {"zh", "en", "mixed"}:
            raise ValueError(f"{query.get('id')}: invalid language")
        acceptable = query.get("acceptable_chunk_ids")
        if not isinstance(acceptable, list):
            raise ValueError(f"{query.get('id')}: acceptable_chunk_ids must be a list")
        if query["category"] == "answerable" and not acceptable:
            raise ValueError(f"{query.get('id')}: answerable query needs acceptable chunk IDs")
        if query["category"] == "out_of_domain" and acceptable:
            raise ValueError(f"{query.get('id')}: out-of-domain query accepts no chunk")
    zh = sum(1 for q in queries if q["language"] == "zh" and q["category"] == "answerable")
    en_mixed = sum(
        1 for q in queries
        if q["language"] in {"en", "mixed"} and q["category"] == "answerable"
    )
    ood = sum(1 for q in queries if q["category"] == "out_of_domain")
    if zh < 8 or en_mixed < 8 or ood < 8:
        raise ValueError(
            f"Need >=8 Chinese, >=8 English/mixed answerable and >=8 out-of-domain; "
            f"got {zh}/{en_mixed}/{ood}"
        )
    return payload


def _score_query(query: dict[str, Any], hits: list[Any]) -> dict[str, Any]:
    returned_ids = [hit.chunk_id for hit in hits]
    record: dict[str, Any] = {
        "id": query["id"],
        "language": query["language"],
        "category": query["category"],
        "query": query["query"],
        "returned": [
            {"chunk_id": hit.chunk_id, "score": hit.score} for hit in hits
        ],
    }
    if query["category"] == "answerable":
        acceptable = set(query["acceptable_chunk_ids"])
        record["acceptable_chunk_ids"] = query["acceptable_chunk_ids"]
        rank = next(
            (index for index, chunk_id in enumerate(returned_ids[:3], start=1) if chunk_id in acceptable),
            None,
        )
        record["hit_at_3"] = rank is not None
        record["first_acceptable_rank"] = rank
        record["reciprocal_rank"] = round(1 / rank, 4) if rank else 0.0
    else:
        record["hit_at_3"] = None
        record["first_acceptable_rank"] = None
        record["reciprocal_rank"] = None
        record["false_recall"] = bool(returned_ids)
    return record


def run_retrieval_benchmark(
    eval_path: str | Path = DEFAULT_RETRIEVAL_EVAL_PATH,
    *,
    knowledge_base: SecurityKnowledgeBase | None = None,
    top_k: int = 3,
) -> dict[str, Any]:
    if not 3 <= top_k <= 8:
        raise ValueError("Hit@3 and MRR@3 require a retrieval depth between 3 and 8")
    dataset = load_retrieval_eval(eval_path)
    kb = knowledge_base or SecurityKnowledgeBase()
    kb.load()
    valid_chunks = {chunk.chunk_id for chunk in kb.chunks}
    for query in dataset["queries"]:
        unknown = set(query["acceptable_chunk_ids"]) - valid_chunks
        if unknown:
            raise ValueError(f"{query['id']}: unknown acceptable chunk IDs {sorted(unknown)}")

    modes: dict[str, Any] = {}
    for mode, config in MODE_CONFIG.items():
        records = []
        for query in dataset["queries"]:
            hits = kb.search(
                query["query"],
                top_k=top_k,
                expand_terms=bool(config["expand_terms"]),
                include_zero=bool(config["include_zero"]),
            )
            records.append(_score_query(query, hits))
        answerable = [r for r in records if r["category"] == "answerable"]
        out_of_domain = [r for r in records if r["category"] == "out_of_domain"]
        hits_count = sum(1 for r in answerable if r["hit_at_3"])
        false_recalls = sum(1 for r in out_of_domain if r["false_recall"])
        by_language: dict[str, Any] = {}
        for language in ("zh", "en", "mixed"):
            lang_answerable = [r for r in answerable if r["language"] == language]
            lang_ood = [r for r in out_of_domain if r["language"] == language]
            if not lang_answerable and not lang_ood:
                continue
            lang_hits = sum(1 for r in lang_answerable if r["hit_at_3"])
            lang_false = sum(1 for r in lang_ood if r["false_recall"])
            by_language[language] = {
                "answerable_count": len(lang_answerable),
                "hit_at_3_hits": lang_hits,
                "hit_at_3": _safe_ratio(lang_hits, len(lang_answerable)),
                "mrr": _mean_reciprocal_rank(lang_answerable),
                "out_of_domain_count": len(lang_ood),
                "out_of_domain_false_recalls": lang_false,
                "out_of_domain_false_recall_rate": _safe_ratio(
                    lang_false, len(lang_ood)
                ),
            }
        failures = {
            "answerable_misses": [
                {
                    "id": r["id"],
                    "language": r["language"],
                    "query": r["query"],
                    "acceptable_chunk_ids": r["acceptable_chunk_ids"],
                    "returned": r["returned"],
                }
                for r in answerable if not r["hit_at_3"]
            ],
            "out_of_domain_false_recalls": [
                {"id": r["id"], "query": r["query"], "returned": r["returned"]}
                for r in out_of_domain if r["false_recall"]
            ],
        }
        modes[mode] = {
            "description": config["description"],
            "metrics": {
                "answerable_count": len(answerable),
                "out_of_domain_count": len(out_of_domain),
                "hit_at_3_hits": hits_count,
                "hit_at_3": _safe_ratio(hits_count, len(answerable)),
                "mrr": _mean_reciprocal_rank(answerable),
                "out_of_domain_false_recalls": false_recalls,
                "out_of_domain_false_recall_rate": _safe_ratio(
                    false_recalls, len(out_of_domain)
                ),
                "by_language": by_language,
            },
            "failures": failures,
            "query_results": records,
        }

    return {
        "metadata": {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "evaluation_kind": "offline_retrieval_benchmark",
            "dataset": dataset.get("name"),
            "query_count": len(dataset["queries"]),
            "top_k": top_k,
            "mode_definitions": MODE_CONFIG,
            "metric_definitions": {
                "hit_at_3": "Fraction of answerable queries with at least one pre-listed acceptable chunk ID in the returned top 3.",
                "mrr": "Mean reciprocal rank of the first acceptable chunk in top 3; miss contributes 0. Denominator is all answerable queries.",
                "out_of_domain_false_recall_rate": "Fraction of out-of-domain queries returning at least one chunk.",
            },
        },
        "modes": modes,
    }


def retrieval_benchmark_markdown(report: dict[str, Any]) -> str:
    meta = report["metadata"]
    lines = [
        "# TracePilot Retrieval Benchmark",
        "",
        f"- Generated: {meta['generated_at']}",
        f"- Dataset: `{meta['dataset']}`",
        f"- Queries: {meta['query_count']}",
        f"- Top-k: {meta['top_k']}",
        "",
        "| Mode | Answerable Hit@3 | MRR@3 | Out-of-domain false recall |",
        "| --- | ---: | ---: | ---: |",
    ]
    labels = {
        "raw_bm25": "Raw BM25 (legacy, includes zero scores)",
        "zero_filtered": "BM25 + remove zero scores",
        "glossary_expanded": "Zero-filter + bilingual glossary + Chinese token overlap",
    }
    for key, payload in report["modes"].items():
        m = payload["metrics"]
        lines.append(
            f"| {labels.get(key, key)} | {m['hit_at_3_hits']}/{m['answerable_count']} "
            f"({m['hit_at_3']:.2%}) | {m['mrr']:.4f} | "
            f"{m['out_of_domain_false_recalls']}/{m['out_of_domain_count']} "
            f"({m['out_of_domain_false_recall_rate']:.2%}) |"
        )
    lines.extend(["", "## Failure queries", ""])
    for key, payload in report["modes"].items():
        lines.extend([f"### {labels.get(key, key)}", ""])
        misses = payload["failures"]["answerable_misses"]
        false_recalls = payload["failures"]["out_of_domain_false_recalls"]
        if not misses and not false_recalls:
            lines.append("- No failures in this mode.")
        for item in misses:
            returned = ", ".join(
                f"{hit['chunk_id']} ({hit['score']})" for hit in item["returned"]
            ) or "—"
            lines.append(
                f"- 有答案未命中 `{item['id']}`（{item['language']}）：{item['query']}；"
                f"可接受：{', '.join(item['acceptable_chunk_ids'])}；返回：{returned}"
            )
        for item in false_recalls:
            returned = ", ".join(
                f"{hit['chunk_id']} ({hit['score']})" for hit in item["returned"]
            )
            lines.append(
                f"- 库外误召回 `{item['id']}`：{item['query']}；返回：{returned}"
            )
        lines.append("")
    return "\n".join(lines)
