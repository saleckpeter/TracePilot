"""Configuration for the resumable evaluation harness.

Secrets are never stored in this model.  Live model credentials are read from
the environment by the runtime model builder only, and only their environment
variable names are recorded in manifests.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
import re
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator


Provider = Literal["offline", "simulated", "live"]
ThinkingMode = Literal["default", "enabled", "disabled"]
SimulationBehavior = Literal["offline", "always_suspicious"]
SimulationUsageStyle = Literal["complete", "with_cache_reasoning", "missing"]


class ModelSpec(BaseModel):
    alias: str | None = None
    provider: Provider = "offline"
    model: str = "offline-policy"
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    thinking_mode: ThinkingMode = "default"
    top_p: float | None = Field(default=None, gt=0.0, le=1.0)
    seed: int | None = None
    base_url: str | None = None
    api_key_env: str = "TRACEPILOT_API_KEY"
    simulation_behavior: SimulationBehavior = "offline"
    simulation_usage: SimulationUsageStyle = "complete"
    notes: str = ""

    @model_validator(mode="after")
    def _validate_provider_specific_options(self) -> "ModelSpec":
        if not self.model.strip():
            raise ValueError("model must not be blank")
        if self.provider == "offline":
            if self.model not in {"offline-policy", "offline"}:
                raise ValueError(
                    "offline provider only supports model 'offline-policy'; "
                    "refusing to silently treat another model id as offline"
                )
            if self.temperature != 0.0 or self.thinking_mode != "default" or self.top_p is not None:
                raise ValueError(
                    "offline provider is deterministic; temperature must be 0, "
                    "thinking_mode=default and top_p=None"
                )
            if self.base_url:
                raise ValueError("offline provider must not have a base_url")
        if self.provider == "simulated":
            if self.temperature != 0.0 or self.thinking_mode != "default" or self.top_p is not None:
                raise ValueError(
                    "simulated provider is deterministic; temperature must be 0, "
                    "thinking_mode=default and top_p=None"
                )
            if self.base_url:
                raise ValueError("simulated provider must not have a base_url")
        if self.provider == "live":
            if self.simulation_behavior != "offline" or self.simulation_usage != "complete":
                raise ValueError("simulation options are only valid for provider=simulated")
        return self

    @model_validator(mode="after")
    def _set_default_alias(self) -> "ModelSpec":
        if not self.alias:
            prefix = {
                "offline": "offline",
                "simulated": "simulated",
                "live": "live",
            }[self.provider]
            self.alias = f"{prefix}:{self.model}"
        return self

    @property
    def resolved_alias(self) -> str:
        return self.alias or self.model

    @property
    def alias_or_model(self) -> str:
        return self.resolved_alias

    def runtime_fingerprint_fields(self) -> dict[str, Any]:
        # Never include the API key itself or an env value; only the env var name.
        return {
            "alias": self.resolved_alias,
            "provider": self.provider,
            "model": self.model,
            "temperature": self.temperature,
            "thinking_mode": self.thinking_mode,
            "top_p": self.top_p,
            "seed": self.seed,
            "base_url": self.base_url,
            "api_key_env": self.api_key_env,
            "simulation_behavior": self.simulation_behavior,
            "simulation_usage": self.simulation_usage,
        }


class ExperimentConfig(BaseModel):
    """Resolved configuration; all paths are strings for JSON reproducibility."""

    experiment_id: str | None = None
    dataset: Literal["legacy", "contrastive", "custom"] = "contrastive"
    dataset_path: str | None = None
    annotations_path: str | None = None
    pairs_path: str | None = None
    split_manifest: str | None = None
    split: Literal["full", "dev", "validation", "holdout"] = "full"
    pair_limit: int | None = Field(default=None, ge=1)
    case_limit: int | None = Field(default=None, ge=1)
    models: list[ModelSpec] = Field(default_factory=lambda: [ModelSpec()])
    repeats: int = Field(default=1, ge=1, le=100)
    concurrency: int = Field(default=1, ge=1, le=32)
    timeout_seconds: float = Field(default=120.0, gt=0)
    max_retries: int = Field(default=0, ge=0, le=10)
    max_output_tokens: int | None = Field(default=None, ge=1)
    seed: int = 0
    output_dir: str = "output/evaluations"
    resume: bool = False
    dry_run: bool = False
    retry_failed: bool = False
    retry_pending: bool = False
    retry_task_id: str | None = None
    interrupt_after_tasks: int | None = Field(default=None, ge=1)
    pricing_path: str | None = None
    retrieval_eval_path: str | None = None
    retrieval_top_k: int = Field(default=5, ge=3, le=8)
    notes: str = ""

    @field_validator("experiment_id")
    @classmethod
    def _safe_experiment_id(cls, value: str | None) -> str | None:
        if value is None:
            return value
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}", value):
            raise ValueError(
                "experiment_id must use letters, digits, dot, underscore or dash (max 100 chars)"
            )
        return value

    @model_validator(mode="after")
    def _validate_scope(self) -> "ExperimentConfig":
        if not self.models:
            raise ValueError("at least one model entry is required")
        aliases = [item.resolved_alias for item in self.models]
        if len(aliases) != len(set(aliases)):
            raise ValueError("model aliases must be unique within one experiment")
        if self.dataset == "custom" and not self.dataset_path:
            raise ValueError("dataset=custom requires dataset_path")
        if self.dataset != "custom" and (self.dataset_path or self.annotations_path or self.pairs_path):
            raise ValueError(
                "dataset_path/annotations_path/pairs_path are only valid with dataset=custom; "
                "refusing to silently ignore them"
            )
        if self.split != "full" and not self.split_manifest:
            raise ValueError("split != full requires split_manifest")
        if self.pair_limit is not None and self.case_limit is not None:
            raise ValueError("Use either pair_limit or case_limit, not both")
        if self.interrupt_after_tasks is not None and self.concurrency != 1:
            raise ValueError(
                "simulated interruption requires concurrency=1; use concurrency=1 for "
                "the deterministic interrupt/resume drill"
            )
        if self.retry_task_id and (
            not self.retry_failed and not self.retry_pending
        ):
            raise ValueError("retry_task_id requires explicit retry_failed/retry_pending intent")
        return self

    @property
    def effective_experiment_id(self) -> str:
        if self.experiment_id:
            return self.experiment_id
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        digest = hashlib.sha256(self.fingerprint_json().encode("utf-8")).hexdigest()[:8]
        return f"exp-{stamp}-{digest}"

    def resolved_alias(self) -> list[str]:
        return [item.resolved_alias for item in self.models]

    def fingerprint_payload(self) -> dict[str, Any]:
        """Everything that changes task outcomes; excludes operational toggles."""
        return {
            "dataset": self.dataset,
            "dataset_path": self.dataset_path,
            "annotations_path": self.annotations_path,
            "pairs_path": self.pairs_path,
            "split_manifest": self.split_manifest,
            "split": self.split,
            "pair_limit": self.pair_limit,
            "case_limit": self.case_limit,
            "models": [item.runtime_fingerprint_fields() for item in self.models],
            "repeats": self.repeats,
            "timeout_seconds": self.timeout_seconds,
            "max_retries": self.max_retries,
            "max_output_tokens": self.max_output_tokens,
            "seed": self.seed,
            "pricing_path": self.pricing_path,
            "retrieval_eval_path": self.retrieval_eval_path,
            "retrieval_top_k": self.retrieval_top_k,
        }

    def fingerprint_json(self) -> str:
        return json.dumps(
            self.fingerprint_payload(), ensure_ascii=False, sort_keys=True, separators=(",", ":")
        )

    def fingerprint(self) -> str:
        return hashlib.sha256(self.fingerprint_json().encode("utf-8")).hexdigest()

    def public_dict(self) -> dict[str, Any]:
        payload = self.model_dump(mode="json")
        payload["experiment_id"] = self.effective_experiment_id
        payload["config_fingerprint"] = self.fingerprint()
        payload["resolved_model_aliases"] = self.resolved_alias()
        return payload


def load_experiment_config(path: str | Path) -> ExperimentConfig:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Experiment config JSON must be an object")
    return ExperimentConfig.model_validate(raw)


def write_experiment_config(path: Path, config: ExperimentConfig) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(config.public_dict(), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
