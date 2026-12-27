"""Normalize provider usage, support time-of-day pricing and aggregate request cost.

Token estimates, balance observations and provider settlement are deliberately
separate concepts.  This module never treats a balance difference as an invoice
and never fills missing token fields with zero.
"""

from __future__ import annotations

from collections import defaultdict
import copy
from datetime import datetime, time, timedelta, timezone
import re
from typing import Any, Mapping, Sequence
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, Field, field_validator


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _integer(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return None


def _first_int(mapping: Mapping[str, Any], *keys: str) -> int | None:
    for key in keys:
        result = _integer(mapping.get(key))
        if result is not None:
            return result
    return None


def extract_usage_from_message(message: Any) -> dict[str, Any]:
    """Return normalized usage from LangChain AIMessage metadata.

    OpenAI's ``completion_tokens`` already includes ``reasoning_tokens`` and its
    prompt tokens already include cached prompt tokens.  We therefore record
    cache hit/miss and reasoning as subsets and never add reasoning again.
    """
    usage_meta = _mapping(getattr(message, "usage_metadata", None))
    response_meta = _mapping(getattr(message, "response_metadata", None))
    token_usage = _mapping(response_meta.get("token_usage"))
    if not token_usage:
        token_usage = _mapping(response_meta.get("usage"))

    input_tokens = _first_int(usage_meta, "input_tokens")
    output_tokens = _first_int(usage_meta, "output_tokens")
    total_tokens = _first_int(usage_meta, "total_tokens")
    input_details = _mapping(usage_meta.get("input_token_details"))
    output_details = _mapping(usage_meta.get("output_token_details"))
    cache_hit = _first_int(input_details, "cache_read", "cache_hit", "cached_tokens")
    cache_miss = _first_int(input_details, "cache_miss", "uncached_tokens", "cache_creation")
    reasoning = _first_int(output_details, "reasoning", "reasoning_tokens")

    sources: list[str] = []
    if usage_meta and any(
        value is not None for value in (input_tokens, output_tokens, total_tokens)
    ):
        sources.append("provider:usage_metadata")
    # It is possible for a provider adapter to put only usage_metadata input
    # fields; use response metadata as a fallback/merge source when needed.
    if token_usage:
        prompt_tokens = _first_int(token_usage, "prompt_tokens", "input_tokens")
        completion_tokens = _first_int(
            token_usage, "completion_tokens", "output_tokens"
        )
        resp_total = _first_int(token_usage, "total_tokens")
        prompt_details = _mapping(token_usage.get("prompt_tokens_details"))
        completion_details = _mapping(token_usage.get("completion_tokens_details"))
        resp_cache_hit = _first_int(
            prompt_details, "cached_tokens", "cache_read", "cache_read_tokens"
        )
        if resp_cache_hit is None:
            # Some OpenAI-compatible gateways expose these two fields at the
            # top level instead of inside prompt_tokens_details.
            resp_cache_hit = _first_int(
                token_usage,
                "prompt_cache_hit_tokens",
                "cache_read_input_tokens",
                "cache_hit_tokens",
            )
        resp_cache_miss = _first_int(
            token_usage,
            "cache_miss_tokens",
            "prompt_cache_miss_tokens",
            "cache_creation_input_tokens",
        )
        if resp_cache_miss is None:
            resp_cache_miss = _first_int(
                prompt_details, "cache_miss_tokens", "cache_creation"
            )
        resp_reasoning = _first_int(
            completion_details, "reasoning_tokens", "reasoning"
        )
        if input_tokens is None and prompt_tokens is not None:
            input_tokens = prompt_tokens
        if output_tokens is None and completion_tokens is not None:
            output_tokens = completion_tokens
        if total_tokens is None:
            total_tokens = resp_total
        if cache_hit is None:
            cache_hit = resp_cache_hit
        if cache_miss is None:
            cache_miss = resp_cache_miss
        if reasoning is None:
            reasoning = resp_reasoning
        if any(
            item is not None
            for item in (prompt_tokens, completion_tokens, resp_total, resp_cache_hit, resp_reasoning)
        ):
            sources.append("provider:response_metadata.token_usage")

    present_input = input_tokens
    present_output = output_tokens

    notes: list[str] = []
    derived_total = False
    if total_tokens is None and present_input is not None and present_output is not None:
        total_tokens = present_input + present_output
        derived_total = True
        notes.append("total_tokens derived arithmetically as input_tokens + output_tokens")
    if cache_hit is not None and cache_miss is None and present_input is not None:
        remaining = present_input - cache_hit
        if remaining >= 0:
            cache_miss = remaining
            notes.append(
                "cache_miss_tokens derived as input_tokens - cache_hit_tokens; input includes cache hits"
            )
        else:
            notes.append(
                "cache_hit_tokens exceeds reported input_tokens; cache_miss_tokens left unknown"
            )
    if reasoning is not None:
        notes.append(
            "reasoning_tokens is a subset of output_tokens for provider-reported OpenAI-style usage; not added again"
        )
    complete = (
        present_input is not None
        and present_output is not None
        and total_tokens is not None
    )
    if not sources:
        notes.append("provider returned no usage fields; all token counts are unknown")
    return {
        "input_tokens": present_input,
        "output_tokens": present_output,
        "total_tokens": total_tokens,
        "cache_hit_tokens": cache_hit,
        "cache_miss_tokens": cache_miss,
        "reasoning_tokens": reasoning,
        "usage_source": (
            "+".join(sources) if sources else "missing"
        ),
        "usage_complete": complete,
        "usage_notes": notes,
        "total_tokens_derived": derived_total,
        "reasoning_is_subset_of_output": reasoning is not None,
        "raw_usage": {
            key: value
            for key, value in (
                (
                    "usage_metadata",
                    copy.deepcopy(dict(usage_meta)) if usage_meta else None,
                ),
                (
                    "response_metadata.token_usage",
                    copy.deepcopy(dict(token_usage)) if token_usage else None,
                ),
            )
            if value is not None
        },
    }


def usage_is_known(record: Mapping[str, Any]) -> bool:
    return (
        record.get("input_tokens") is not None
        and record.get("output_tokens") is not None
        and record.get("total_tokens") is not None
    )


class PriceWindow(BaseModel):
    name: str
    start: str = Field(pattern=r"^\d{2}:\d{2}$")
    end: str = Field(pattern=r"^\d{2}:\d{2}$")
    input_per_million: float = Field(ge=0)
    output_per_million: float = Field(ge=0)
    cache_hit_per_million: float | None = Field(default=None, ge=0)
    cache_miss_per_million: float | None = Field(default=None, ge=0)

    @field_validator("start", "end")
    @classmethod
    def _valid_clock(cls, value: str) -> str:
        hours, minutes = (int(part) for part in value.split(":"))
        if not (0 <= hours <= 23 and 0 <= minutes <= 59):
            raise ValueError("time window must be HH:MM")
        return value


class PriceRule(BaseModel):
    model: str = Field(min_length=1)
    currency: str = Field(min_length=1)
    effective_date: str
    timezone: str = "UTC"
    source: str = Field(min_length=1)
    input_per_million: float = Field(ge=0)
    output_per_million: float = Field(ge=0)
    cache_hit_per_million: float | None = Field(default=None, ge=0)
    cache_miss_per_million: float | None = Field(default=None, ge=0)
    time_windows: list[PriceWindow] = Field(default_factory=list)
    notes: str = ""


class PricingTable(BaseModel):
    schema_version: str = "tracepilot-pricing/1.0"
    rules: list[PriceRule] = Field(min_length=1)

    @classmethod
    def from_file(cls, path: str) -> "PricingTable":
        from pathlib import Path
        import json

        return cls.model_validate(json.loads(Path(path).read_text(encoding="utf-8")))


def _resolve_timezone(name: str):
    if name.upper() in {"UTC", "ETC/UTC", "Z"}:
        return timezone.utc
    match = re.fullmatch(r"([+-])(\d{2}):(\d{2})", name)
    if match:
        sign = 1 if match.group(1) == "+" else -1
        return timezone(
            sign * timedelta(hours=int(match.group(2)), minutes=int(match.group(3)))
        )
    try:
        return ZoneInfo(name)
    except ZoneInfoNotFoundError as error:
        raise ValueError(
            f"Unknown timezone {name!r}; use UTC, a +HH:MM offset or an installed IANA zone"
        ) from error


def _clock(value: str) -> time:
    hour, minute = (int(part) for part in value.split(":"))
    return time(hour, minute)


def _window_contains(window: PriceWindow, local_dt: datetime) -> bool:
    now = local_dt.timetz().replace(tzinfo=None)
    start, end = _clock(window.start), _clock(window.end)
    if start <= end:
        return start <= now < end
    return now >= start or now < end


def _rule_for_model(pricing: PricingTable, model: str) -> PriceRule | None:
    for rule in pricing.rules:
        if rule.model == model:
            return rule
    return None


def estimate_request_cost(
    usage: Mapping[str, Any],
    *,
    model: str,
    at: datetime,
    pricing: PricingTable | None,
) -> dict[str, Any]:
    """Estimate a token-based cost only; never represent it as a final invoice."""
    if pricing is None:
        return {
            "available": False,
            "reason": "no_pricing_table",
            "estimated_cost": None,
            "cost_basis": "not_available",
        }
    rule = _rule_for_model(pricing, model)
    if rule is None:
        return {
            "available": False,
            "reason": f"no_price_rule_for_model:{model}",
            "estimated_cost": None,
            "cost_basis": "not_available",
        }
    if usage.get("usage_source") in {"not_applicable_local_model"}:
        return {
            "available": False,
            "reason": "local_deterministic_model_has_no_token_usage",
            "estimated_cost": None,
            "cost_basis": "not_applicable",
        }
    if not usage_is_known(usage):
        return {
            "available": False,
            "reason": "token_usage_missing",
            "estimated_cost": None,
            "cost_basis": "unknown",
            "rule": rule.model_dump(mode="json"),
        }
    try:
        tz = _resolve_timezone(rule.timezone)
    except ValueError as error:
        return {
            "available": False,
            "reason": str(error),
            "estimated_cost": None,
            "cost_basis": "invalid_pricing_timezone",
        }
    local_dt = at.astimezone(tz)
    window = next(
        (item for item in rule.time_windows if _window_contains(item, local_dt)),
        None,
    )
    input_rate = (window.input_per_million if window else rule.input_per_million)
    output_rate = (window.output_per_million if window else rule.output_per_million)
    hit_rate = (
        window.cache_hit_per_million
        if window and window.cache_hit_per_million is not None
        else rule.cache_hit_per_million
    )
    miss_rate = (
        window.cache_miss_per_million
        if window and window.cache_miss_per_million is not None
        else rule.cache_miss_per_million
    )
    input_tokens = int(usage["input_tokens"])
    output_tokens = int(usage["output_tokens"])
    cache_hit = usage.get("cache_hit_tokens")
    cache_miss = usage.get("cache_miss_tokens")
    notes: list[str] = []
    if cache_hit is not None and hit_rate is not None:
        miss_count = cache_miss if cache_miss is not None else input_tokens - int(cache_hit)
        if miss_count < 0:
            return {
                "available": False,
                "reason": "cache_tokens_exceed_input_tokens",
                "estimated_cost": None,
                "cost_basis": "invalid_usage",
                "rule": rule.model_dump(mode="json"),
            }
        input_cost = (int(cache_hit) * hit_rate + int(miss_count) * (miss_rate if miss_rate is not None else input_rate)) / 1_000_000
        if miss_rate is None:
            notes.append("cache miss rate missing; base input rate used for cache misses")
    else:
        input_cost = input_tokens * input_rate / 1_000_000
        if cache_hit is not None and hit_rate is None:
            notes.append("cache tokens reported but no cache-hit price; base input rate used")
    # Reasoning tokens are already included in output_tokens for the
    # OpenAI-compatible format; do not add them to output cost again.
    output_cost = output_tokens * output_rate / 1_000_000
    estimated = round(input_cost + output_cost, 8)
    return {
        "available": True,
        "estimated_cost": estimated,
        "currency": rule.currency,
        "cost_basis": "token_estimate_not_invoice",
        "pricing_model": rule.model,
        "pricing_source": rule.source,
        "effective_date": rule.effective_date,
        "timezone": rule.timezone,
        "local_time": local_dt.isoformat(),
        "time_window": window.name if window else None,
        "rates_per_million": {
            "input": input_rate,
            "output": output_rate,
            "cache_hit": hit_rate,
            "cache_miss": miss_rate,
        },
        "notes": notes,
    }


def _safe_sum(records: Sequence[Mapping[str, Any]], field: str) -> int:
    return sum(
        int(record[field])
        for record in records
        if isinstance(record.get(field), int) and not isinstance(record.get(field), bool)
    )


def _aggregate_subset(
    requests: Sequence[Mapping[str, Any]],
    pricing: PricingTable | None,
) -> dict[str, Any]:
    priced = [request for request in requests if request.get("provider") != "local"]
    simulated_requests = [r for r in requests if r.get("simulated") is True]
    local_requests = [r for r in requests if r.get("usage_source") == "not_applicable_local_model"]
    real_requests = [
        r
        for r in requests
        if r.get("simulated") is not True
        and r.get("usage_source") != "not_applicable_local_model"
    ]
    unknown_real = [r for r in real_requests if not usage_is_known(r)]
    unknown_simulated = [r for r in simulated_requests if not usage_is_known(r)]
    known_real = [r for r in real_requests if usage_is_known(r)]
    known_simulated = [r for r in simulated_requests if usage_is_known(r)]

    def token_totals(rows: Sequence[Mapping[str, Any]]) -> dict[str, int | None]:
        """Sum each field independently; partial requests still contribute known fields."""
        fields = (
            "input_tokens",
            "output_tokens",
            "total_tokens",
            "cache_hit_tokens",
            "cache_miss_tokens",
            "reasoning_tokens",
        )
        result: dict[str, int | None] = {}
        for field in fields:
            values = [
                int(row[field])
                for row in rows
                if isinstance(row.get(field), int) and not isinstance(row.get(field), bool)
            ]
            result[f"{field}_known"] = sum(values) if values else None
            result[f"{field}_missing_requests"] = len(rows) - len(values)
        result["complete_requests"] = sum(1 for row in rows if usage_is_known(row))
        result["incomplete_requests"] = len(rows) - result["complete_requests"]
        return result

    def cost_totals(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        estimates = [row.get("cost") or {} for row in rows]
        available = [item for item in estimates if item.get("available")]
        unknown = [
            row
            for row in rows
            if not (row.get("cost") or {}).get("available")
            and row.get("usage_source") != "not_applicable_local_model"
        ]
        currencies = sorted({str(item.get("currency")) for item in available if item.get("currency")})
        return {
            "available": bool(available) and not unknown and len(available) == len(rows),
            "estimated_cost": (
                round(sum(float(item["estimated_cost"]) for item in available), 8)
                if available and len(currencies) <= 1
                else None
            ),
            "currency": currencies[0] if len(currencies) == 1 else ("mixed" if currencies else None),
            "requests_with_estimate": len(available),
            "requests_without_estimate": len(unknown),
            "cost_basis": "token_estimate_not_invoice",
            "pricing_missing_count": len(rows) - len(available) - len(unknown),
        }

    return {
        "request_count": len(requests),
        "request_count_real_provider": len(real_requests),
        "request_count_simulated": len(simulated_requests),
        "request_count_local_not_applicable": len(local_requests),
        "requests_with_known_usage_real": len(known_real),
        "requests_with_unknown_usage_real": len(unknown_real),
        "requests_with_known_usage_simulated": len(known_simulated),
        "requests_with_unknown_usage_simulated": len(unknown_simulated),
        "tokens_real_known": token_totals(real_requests),
        "tokens_simulated_known": token_totals(simulated_requests),
        "token_usage_unknown_requests": len(unknown_real) + len(unknown_simulated),
        "estimated_cost_real": cost_totals(real_requests),
        "estimated_cost_simulated": cost_totals(simulated_requests),
        "simulated_usage_present": bool(simulated_requests),
        "simulated_usage_note": (
            "Simulated token counts are synthetic and never included in real provider spend."
            if simulated_requests
            else None
        ),
    }


def summarize_usage(
    requests: Sequence[Mapping[str, Any]],
    *,
    pricing: PricingTable | None = None,
    experiment_id: str = "",
    triage_runs: int | None = None,
    extra_metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Aggregate request usage by request, case, group, model, round, batch and experiment."""
    dims: dict[str, dict[str, list[Mapping[str, Any]]]] = {
        "by_case": defaultdict(list),
        "by_group": defaultdict(list),
        "by_model": defaultdict(list),
        "by_round": defaultdict(list),
        "by_batch": defaultdict(list),
    }
    for request in requests:
        dims["by_case"][str(request.get("alert_id") or "unknown")].append(request)
        dims["by_group"][str(request.get("group") or "unknown")].append(request)
        dims["by_model"][str(request.get("model_alias") or request.get("requested_model") or "unknown")].append(request)
        dims["by_round"][str(request.get("round") or "unknown")].append(request)
        dims["by_batch"][str(request.get("batch_id") or request.get("round") or "unknown")].append(request)
    by_request = []
    for request in requests:
        cost = request.get("cost") or {}
        by_request.append(
            {
                "request_id": request.get("request_id"),
                "task_id": request.get("task_id"),
                "attempt": request.get("attempt"),
                "group": request.get("group"),
                "model_alias": request.get("model_alias"),
                "round": request.get("round"),
                "batch_id": request.get("batch_id")
                or (f"round-{request.get('round')}" if request.get("round") is not None else None),
                "alert_id": request.get("alert_id"),
                "provider": request.get("provider"),
                "requested_model": request.get("requested_model"),
                "status": request.get("status"),
                "duration_ms": request.get("duration_ms"),
                "usage_source": request.get("usage_source"),
                "usage_complete": usage_is_known(request),
                "input_tokens": request.get("input_tokens"),
                "output_tokens": request.get("output_tokens"),
                "total_tokens": request.get("total_tokens"),
                "cache_hit_tokens": request.get("cache_hit_tokens"),
                "cache_miss_tokens": request.get("cache_miss_tokens"),
                "reasoning_tokens": request.get("reasoning_tokens"),
                "simulated": bool(request.get("simulated")),
                "billing_status": request.get("billing_status"),
                "estimated_cost": cost.get("estimated_cost"),
                "currency": cost.get("currency"),
                "cost_basis": cost.get("cost_basis"),
                "cost_available": bool(cost.get("available")),
                "cost_reason": cost.get("reason"),
            }
        )
    return {
        "schema_version": "tracepilot-usage/1.0",
        "experiment_id": experiment_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "triage_runs": triage_runs,
        "totals": _aggregate_subset(requests, pricing),
        "by_request": by_request,
        "by_case": {
            key: _aggregate_subset(rows, pricing) for key, rows in sorted(dims["by_case"].items())
        },
        "by_group": {
            key: _aggregate_subset(rows, pricing) for key, rows in sorted(dims["by_group"].items())
        },
        "by_model": {
            key: _aggregate_subset(rows, pricing) for key, rows in sorted(dims["by_model"].items())
        },
        "by_round": {
            key: _aggregate_subset(rows, pricing) for key, rows in sorted(dims["by_round"].items())
        },
        "by_batch": {
            key: _aggregate_subset(rows, pricing) for key, rows in sorted(dims["by_batch"].items())
        },
        "by_experiment": (
            {experiment_id: _aggregate_subset(requests, pricing)}
            if experiment_id
            else {}
        ),
        "pricing": (
            {
                "schema_version": pricing.schema_version,
                "rules": [rule.model_dump(mode="json") for rule in pricing.rules],
            }
            if pricing
            else None
        ),
        "cost_basis": "token_estimate_not_provider_invoice",
        "balance_delta": {
            "status": "not_collected",
            "note": (
                "No account balance API is called. A future balance difference may be "
                "recorded only as an observation and is not an invoice."
            ),
        },
        "provider_settlement": {
            "status": "not_available",
            "note": (
                "Per-request API responses do not contain final provider settlement. "
                "This report does not equate token estimates or balance deltas with a bill."
            ),
        },
        "extra_metadata": dict(extra_metadata or {}),
    }
