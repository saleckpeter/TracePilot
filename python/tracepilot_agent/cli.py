from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .agent import InvestigationAgent
from .env import load_local_env
from .evaluation import (
    alert_only_recompute_markdown,
    comparison_markdown,
    recompute_alert_only_report,
    run_comparison,
)
from .retrieval_evaluation import (
    retrieval_benchmark_markdown,
    run_retrieval_benchmark,
)


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "output" / "evaluations"


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")


def _print_json(data) -> None:
    print(json.dumps(data, ensure_ascii=False, indent=2))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tracepilot-agent",
        description="Python LangChain security triage agent",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    triage = subparsers.add_parser("triage", help="Investigate one alert")
    triage.add_argument("--alert-id", required=True)
    triage.add_argument("--provider", choices=["offline", "live"])
    triage.add_argument("--no-rag", action="store_true")

    search = subparsers.add_parser("search", help="Search security knowledge")
    search.add_argument("query")
    search.add_argument("--top-k", type=int, default=3)

    evaluate = subparsers.add_parser(
        "evaluate", help="Compare baseline, alert-only and RAG-agent runs"
    )
    evaluate.add_argument("--provider", choices=["offline", "live"], default="offline")
    evaluate.add_argument("--dataset", choices=["legacy", "contrastive"], default="legacy")
    evaluate.add_argument("--limit", type=int, default=None)
    evaluate.add_argument(
        "--full",
        action="store_true",
        help="Evaluate every case in the selected dataset (24 for contrastive)",
    )
    evaluate.add_argument("--no-rag", action="store_true")
    evaluate.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)

    recompute = subparsers.add_parser(
        "recompute-alert-only",
        help="Offline audit of a saved report's alert_only outputs (no model calls)",
    )
    recompute.add_argument("--input", type=Path, required=True)
    recompute.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)

    retrieval = subparsers.add_parser(
        "retrieval-eval",
        help="Offline retrieval benchmark: raw BM25, zero-filter, glossary expansion",
    )
    retrieval.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    retrieval.add_argument("--top-k", type=int, choices=range(3, 9), default=3)

    from .experiment_cli import add_experiment_subcommands

    add_experiment_subcommands(subparsers)
    return parser


def main() -> int:
    _configure_stdio()
    load_local_env()
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "recompute-alert-only":
        source = json.loads(args.input.read_text(encoding="utf-8"))
        report = recompute_alert_only_report(source)
        args.output_dir.mkdir(parents=True, exist_ok=True)
        json_path = args.output_dir / f"{args.input.stem}.recomputed-alert-only.json"
        markdown_path = args.output_dir / f"{args.input.stem}.recomputed-alert-only.md"
        json_path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        markdown_path.write_text(
            alert_only_recompute_markdown(report), encoding="utf-8"
        )
        metrics = report["systems"]["alert_only"]["metrics"]
        print(f"JSON: {json_path}")
        print(f"Markdown: {markdown_path}")
        print(
            f"alert_only: correct={metrics['verdict_correct_runs']}/{metrics['cases']}, "
            f"claimed={metrics['claimed_evidence_runs']}/{metrics['cases']}, "
            f"valid={metrics['with_valid_evidence_runs']}/{metrics['cases']}, "
            f"invalid={metrics['with_invalid_evidence_runs']}/{metrics['cases']}, "
            f"needs_review={metrics['needs_review_runs']}/{metrics['cases']}, "
            f"failures={metrics['failures']}"
        )
        return 0

    if args.command == "retrieval-eval":
        report = run_retrieval_benchmark(top_k=args.top_k)
        args.output_dir.mkdir(parents=True, exist_ok=True)
        json_path = args.output_dir / "retrieval_eval.json"
        markdown_path = args.output_dir / "retrieval_eval.md"
        json_path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        markdown_path.write_text(
            retrieval_benchmark_markdown(report), encoding="utf-8"
        )
        print(f"JSON: {json_path}")
        print(f"Markdown: {markdown_path}")
        for name, payload in report["modes"].items():
            metrics = payload["metrics"]
            print(
                f"{name}: hit@3={metrics['hit_at_3']:.2%}, mrr={metrics['mrr']:.4f}, "
                f"ood_false_recall={metrics['out_of_domain_false_recall_rate']:.2%}"
            )
        return 0

    if args.command == "experiment":
        from .experiment_cli import handle_experiment_command

        return handle_experiment_command(args, parser)

    if args.command == "recompute-experiment":
        from .experiment_cli import handle_recompute_command

        return handle_recompute_command(args)

    agent = InvestigationAgent()

    if args.command == "triage":
        result = agent.run(
            args.alert_id,
            provider=args.provider,
            use_rag=not args.no_rag,
        )
        _print_json(result.model_dump(mode="json"))
        return 0

    if args.command == "search":
        hits = agent.knowledge_base.search(args.query, top_k=args.top_k)
        _print_json([hit.model_dump(mode="json") for hit in hits])
        return 0

    if args.command == "evaluate":
        if args.full and args.limit is not None:
            parser.error("--full and --limit are mutually exclusive")
        if args.dataset == "contrastive" and not args.full and args.limit is None:
            parser.error(
                "--dataset contrastive requires --full (24 cases) or an explicit --limit; "
                "the legacy 12-case default is not applied silently"
            )
        try:
            report = run_comparison(
                provider=args.provider,
                limit=args.limit,
                use_rag=not args.no_rag,
                dataset=args.dataset,
                full=args.full,
            )
        except ValueError as error:
            parser.error(str(error))
        args.output_dir.mkdir(parents=True, exist_ok=True)
        stamp = report["metadata"]["generated_at"].replace(":", "-").replace(".", "-")
        prefix = "evaluation_contrastive" if args.dataset == "contrastive" else "evaluation"
        json_path = args.output_dir / f"{prefix}_{stamp}.json"
        markdown_path = args.output_dir / f"{prefix}_{stamp}.md"
        json_path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        markdown_path.write_text(
            comparison_markdown(report),
            encoding="utf-8",
        )
        print(f"JSON: {json_path}")
        print(f"Markdown: {markdown_path}")
        print(
            f"dataset={report['metadata']['dataset']} cases={report['metadata']['case_count']} "
            f"full={report['metadata']['selection_is_full']} "
            f"labels={report['metadata']['label_status']} "
            f"draft={report['metadata']['metrics_are_draft']}"
        )
        for name, payload in report["systems"].items():
            metrics = payload["metrics"]
            print(
                f"{name}: accuracy={metrics['verdict_accuracy']:.2%}, "
                f"malicious_recall={metrics['malicious_recall']:.2%}, "
                f"citation_coverage={metrics['citation_coverage']:.2%}, "
                f"avg_tools={metrics['average_tool_calls']:.2f}"
            )
            pair_metrics = payload.get("pair_metrics")
            if pair_metrics:
                if not pair_metrics["pairs_evaluated"]:
                    print(f"  no_complete_pairs, false_releases={pair_metrics['false_release_count']}")
                    continue
                direction = (f"{pair_metrics['change_direction_accuracy']:.2%}"
                             if pair_metrics["expected_change_pairs"] else "n/a")
                consistency = (f"{pair_metrics['irrelevant_consistency_rate']:.2%}"
                               if pair_metrics["irrelevant_pairs"] else "n/a")
                print(
                    f"  pairs_both_correct={pair_metrics['both_correct_pairs']}/"
                    f"{pair_metrics['pairs_evaluated']}, "
                    f"change_direction={direction}, "
                    f"irrelevant_consistency={consistency}, "
                    f"false_releases={pair_metrics['false_release_count']}"
                )
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
