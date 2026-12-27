"""CLI integration for the resumable experiment harness and model-free recompute."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import shlex
import sys
from typing import Any

from .experiment_config import ExperimentConfig, ModelSpec, load_experiment_config
from .experiment_runner import (
    ExperimentConfigMismatch,
    ExperimentExistsError,
    ExperimentRecoveryError,
    ExperimentRuntimeMismatch,
    SimulatedInterruption,
    print_batch_summary,
    resolve_experiment_dir,
    run_experiment,
)
from .models import LiveModelConfigurationError
from .recompute import recompute_experiment


def add_experiment_subcommands(subparsers: Any) -> None:
    evaluate = subparsers.add_parser(
        "experiment",
        help="Resumable multi-model/multi-round experiment harness (offline by default)",
    )
    evaluate.add_argument("--config", type=Path, help="JSON experiment config; no secrets")
    evaluate.add_argument("--experiment-id", default=None)
    evaluate.add_argument("--provider", choices=["offline", "simulated", "live"], default=None)
    evaluate.add_argument("--model", default=None)
    evaluate.add_argument("--temperature", type=float, default=None)
    evaluate.add_argument("--thinking-mode", choices=["default", "enabled", "disabled"], default=None)
    evaluate.add_argument("--top-p", type=float, default=None)
    evaluate.add_argument("--simulation-behavior", choices=["offline", "always_suspicious"], default=None)
    evaluate.add_argument("--simulation-usage", choices=["complete", "with_cache_reasoning", "missing"], default=None)
    evaluate.add_argument("--base-url", default=None)
    evaluate.add_argument("--api-key-env", default=None)
    evaluate.add_argument("--dataset", choices=["legacy", "contrastive", "custom"], default=None)
    evaluate.add_argument("--dataset-path", default=None)
    evaluate.add_argument("--annotations", default=None)
    evaluate.add_argument("--pairs", default=None)
    evaluate.add_argument("--split-manifest", default=None)
    evaluate.add_argument("--split", choices=["full", "dev", "validation", "holdout"], default=None)
    evaluate.add_argument("--pair-limit", type=int, default=None)
    evaluate.add_argument("--case-limit", type=int, default=None)
    evaluate.add_argument("--repeats", type=int, default=None)
    evaluate.add_argument("--concurrency", type=int, default=None)
    evaluate.add_argument("--timeout", type=float, default=None)
    evaluate.add_argument("--retries", type=int, default=None, help="Automatic retry limit for rate-limit failures")
    evaluate.add_argument("--max-output-tokens", type=int, default=None)
    evaluate.add_argument("--seed", type=int, default=None)
    evaluate.add_argument("--output-dir", default=None)
    evaluate.add_argument("--resume", action="store_true", default=None)
    evaluate.add_argument("--dry-run", action="store_true", default=None, help="Preview plan without writing files")
    evaluate.add_argument("--retry-failed", action="store_true", default=None)
    evaluate.add_argument("--retry-pending", action="store_true", default=None)
    evaluate.add_argument("--retry-task-id", default=None)
    evaluate.add_argument("--interrupt-after-tasks", type=int, default=None)
    evaluate.add_argument("--pricing", default=None)
    evaluate.add_argument("--retrieval-eval", default=None)
    evaluate.add_argument("--retrieval-top-k", type=int, default=None)

    recompute = subparsers.add_parser(
        "recompute-experiment",
        help="Model-free recomputation and CSV consistency check for an experiment directory",
    )
    recompute.add_argument("--experiment-dir", type=Path, required=True)
    recompute.add_argument("--no-write", action="store_true")


def _apply_cli_overrides(config: ExperimentConfig, args: argparse.Namespace, parser: argparse.ArgumentParser) -> ExperimentConfig:
    text_fields = {
        "experiment_id": args.experiment_id,
        "dataset_path": args.dataset_path,
        "annotations_path": args.annotations,
        "pairs_path": args.pairs,
        "split_manifest": args.split_manifest,
        "dataset": args.dataset,
        "split": args.split,
        "output_dir": args.output_dir,
        "pricing_path": args.pricing,
        "retrieval_eval_path": args.retrieval_eval,
        "retry_task_id": args.retry_task_id,
    }
    updates = {key: value for key, value in text_fields.items() if value is not None}
    int_fields = {
        "pair_limit": args.pair_limit,
        "case_limit": args.case_limit,
        "repeats": args.repeats,
        "concurrency": args.concurrency,
        "max_retries": args.retries,
        "max_output_tokens": args.max_output_tokens,
        "seed": args.seed,
        "retrieval_top_k": args.retrieval_top_k,
        "interrupt_after_tasks": args.interrupt_after_tasks,
    }
    updates.update({key: value for key, value in int_fields.items() if value is not None})
    if args.timeout is not None:
        updates["timeout_seconds"] = args.timeout
    for key in ("resume", "dry_run", "retry_failed", "retry_pending"):
        value = getattr(args, key)
        if value is not None:
            updates[key] = value
    model_flags_provided = any(
        getattr(args, name) is not None
        for name in (
            "provider",
            "model",
            "temperature",
            "thinking_mode",
            "top_p",
            "simulation_behavior",
            "simulation_usage",
            "base_url",
            "api_key_env",
        )
    )
    if model_flags_provided:
        if len(config.models) != 1:
            parser.error(
                "model/provider CLI flags require a single-model config; edit a multi-model config JSON instead"
            )
        old = config.models[0].model_dump()
        if args.provider is not None:
            old["provider"] = args.provider
        if args.model is not None:
            old["model"] = args.model
        if args.temperature is not None:
            old["temperature"] = args.temperature
        if args.thinking_mode is not None:
            old["thinking_mode"] = args.thinking_mode
        if args.top_p is not None:
            old["top_p"] = args.top_p
        if args.simulation_behavior is not None:
            old["simulation_behavior"] = args.simulation_behavior
        if args.simulation_usage is not None:
            old["simulation_usage"] = args.simulation_usage
        if args.base_url is not None:
            old["base_url"] = args.base_url
        if args.api_key_env is not None:
            old["api_key_env"] = args.api_key_env
        if args.seed is not None:
            old["seed"] = args.seed
        # Alias may have been auto-derived from an old provider/model; let the
        # validator derive a new alias only if it was not explicitly set in the
        # source config.
        old_alias = config.models[0].alias
        source_alias = old_alias if not (
            old_alias and old_alias.startswith(f"{config.models[0].provider}:{config.models[0].model}")
        ) else None
        old["alias"] = source_alias
        updates["models"] = [ModelSpec.model_validate(old)]
    try:
        return ExperimentConfig.model_validate({**config.model_dump(mode="python"), **updates})
    except Exception as error:
        parser.error(f"invalid experiment options: {error}")
        raise


def handle_experiment_command(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    if args.config:
        try:
            config = load_experiment_config(args.config)
        except (OSError, ValueError) as error:
            parser.error(f"cannot load experiment config: {error}")
            raise
        # A saved run captures past operations, not authorization to retry
        # pending requests, interrupt again, or resume without an explicit flag.
        if config.experiment_id and args.config.resolve() == (resolve_experiment_dir(config) / "config.json").resolve():
            config = config.model_copy(update={
                "interrupt_after_tasks": None, "resume": False, "dry_run": False,
                "retry_pending": False, "retry_failed": False, "retry_task_id": None,
            })
        config = _apply_cli_overrides(config, args, parser)
    else:
        provider = args.provider or "offline"
        if provider == "offline":
            default_model = "offline-policy"
        elif provider == "simulated":
            default_model = "sim-balanced"
        else:
            default_model = None
        model = args.model or default_model
        if not model:
            parser.error("--model is required when --provider live")
        try:
            spec = ModelSpec(
                provider=provider,
                model=model,
                temperature=args.temperature if args.temperature is not None else 0.0,
                thinking_mode=args.thinking_mode or "default",
                top_p=args.top_p,
                seed=args.seed,
                base_url=args.base_url,
                api_key_env=args.api_key_env or "TRACEPILOT_API_KEY",
                simulation_behavior=args.simulation_behavior or "offline",
                simulation_usage=args.simulation_usage or "complete",
            )
        except Exception as error:
            parser.error(f"invalid model options: {error}")
            raise
        config = ExperimentConfig(
            experiment_id=args.experiment_id,
            dataset=args.dataset or "contrastive",
            dataset_path=args.dataset_path,
            annotations_path=args.annotations,
            pairs_path=args.pairs,
            split_manifest=args.split_manifest,
            split=args.split or "full",
            pair_limit=args.pair_limit,
            case_limit=args.case_limit,
            models=[spec],
            repeats=args.repeats if args.repeats is not None else 1,
            concurrency=args.concurrency if args.concurrency is not None else 1,
            timeout_seconds=args.timeout if args.timeout is not None else 120.0,
            max_retries=args.retries if args.retries is not None else 0,
            max_output_tokens=args.max_output_tokens,
            seed=args.seed if args.seed is not None else 0,
            output_dir=args.output_dir or "output/evaluations",
            resume=bool(args.resume),
            dry_run=bool(args.dry_run),
            retry_failed=bool(args.retry_failed),
            retry_pending=bool(args.retry_pending),
            retry_task_id=args.retry_task_id,
            interrupt_after_tasks=args.interrupt_after_tasks,
            pricing_path=args.pricing,
            retrieval_eval_path=args.retrieval_eval,
            retrieval_top_k=args.retrieval_top_k if args.retrieval_top_k is not None else 5,
        )
    if not config.resume and not config.experiment_id:
        config = config.model_copy(update={"experiment_id": config.effective_experiment_id})
    try:
        result = run_experiment(config)
    except SimulatedInterruption as error:
        experiment_id = config.effective_experiment_id
        print(f"SIMULATED INTERRUPTION: {error}", file=sys.stderr)
        print(f"Experiment ID: {experiment_id}", file=sys.stderr)
        saved = resolve_experiment_dir(config) / "config.json"
        resume_command = (
            f"python scripts/tracepilot.py experiment --config {shlex.quote(saved.as_posix())} --resume"
        )
        print(f"Journal preserved. Resume with: {resume_command}", file=sys.stderr)
        return 130
    except (
        ExperimentExistsError,
        ExperimentConfigMismatch,
        ExperimentRuntimeMismatch,
        ExperimentRecoveryError,
        LiveModelConfigurationError,
        ValueError,
        OSError,
    ) as error:
        print(f"ERROR: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    if result.get("dry_run"):
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    print(print_batch_summary(result))
    print(json.dumps(result.get("artifacts", {}), ensure_ascii=False, indent=2))
    return 0


def handle_recompute_command(args: argparse.Namespace) -> int:
    result = recompute_experiment(args.experiment_dir, write=not args.no_write)
    summary = {
        "ok": result.get("ok"),
        "experiment_id": result.get("experiment_id"),
        "errors": result.get("errors"),
        "usage": (result.get("recomputed") or {}).get("usage"),
        "csv": (result.get("recomputed") or {}).get("csv"),
        "recomputed_metrics_path": result.get("recomputed_metrics_path"),
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") else 1
