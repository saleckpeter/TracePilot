from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from tracepilot_agent.usage_accounting import (
    PriceRule,
    PriceWindow,
    PricingTable,
    _resolve_timezone,
    estimate_request_cost,
    extract_usage_from_message,
    summarize_usage,
)


def test_usage_metadata_does_not_double_count_reasoning_or_cache() -> None:
    message = SimpleNamespace(
        usage_metadata={
            "input_tokens": 1000,
            "output_tokens": 500,
            "total_tokens": 1500,
            "input_token_details": {"cache_read": 200},
            "output_token_details": {"reasoning_tokens": 120},
        },
        response_metadata={},
    )
    usage = extract_usage_from_message(message)
    assert usage["input_tokens"] == 1000
    assert usage["output_tokens"] == 500
    assert usage["total_tokens"] == 1500
    assert usage["cache_hit_tokens"] == 200
    assert usage["cache_miss_tokens"] == 800
    assert usage["reasoning_tokens"] == 120
    assert usage["reasoning_is_subset_of_output"] is True
    assert usage["usage_source"] == "provider:usage_metadata"
    assert usage["usage_complete"] is True


def test_openai_token_usage_fallback_and_derived_total() -> None:
    message = SimpleNamespace(
        usage_metadata=None,
        response_metadata={
            "token_usage": {
                "prompt_tokens": 1200,
                "completion_tokens": 300,
                "total_tokens": 1500,
                "prompt_tokens_details": {"cached_tokens": 240},
                "completion_tokens_details": {"reasoning_tokens": 80},
            }
        },
    )
    usage = extract_usage_from_message(message)
    assert usage["input_tokens"] == 1200
    assert usage["output_tokens"] == 300
    assert usage["total_tokens"] == 1500
    assert usage["cache_hit_tokens"] == 240
    assert usage["cache_miss_tokens"] == 960
    assert usage["reasoning_tokens"] == 80
    assert "reasoning" in " ".join(usage["usage_notes"])

    no_total = SimpleNamespace(
        usage_metadata={"input_tokens": 7, "output_tokens": 3},
        response_metadata={},
    )
    derived = extract_usage_from_message(no_total)
    assert derived["total_tokens"] == 10 and derived["total_tokens_derived"] is True


def test_top_level_prompt_cache_fields_cost_and_partial_usage_sums() -> None:
    message = SimpleNamespace(
        usage_metadata={
            "input_tokens": 1000,
            "output_tokens": 20,
            "total_tokens": 1020,
            "input_token_details": {},
            "output_token_details": {"reasoning": 8},
        },
        response_metadata={
            "token_usage": {
                "prompt_tokens": 1000,
                "completion_tokens": 20,
                "total_tokens": 1020,
                "prompt_tokens_details": None,
                "completion_tokens_details": {"reasoning_tokens": 8},
                "prompt_cache_hit_tokens": 800,
                "prompt_cache_miss_tokens": 200,
            }
        },
    )
    usage = extract_usage_from_message(message)
    assert usage["cache_hit_tokens"] == 800
    assert usage["cache_miss_tokens"] == 200
    assert usage["reasoning_tokens"] == 8
    assert usage["raw_usage"]["response_metadata.token_usage"]["prompt_cache_hit_tokens"] == 800
    pricing = PricingTable(
        rules=[
            PriceRule(
                model="mock",
                currency="USD",
                effective_date="2026-01-01",
                timezone="UTC",
                source="synthetic arithmetic fixture",
                input_per_million=2.0,
                output_per_million=8.0,
                cache_hit_per_million=0.5,
                cache_miss_per_million=2.0,
            )
        ]
    )
    estimate = estimate_request_cost(
        usage,
        model="mock",
        at=datetime(2026, 12, 25, 4, 0, tzinfo=timezone.utc),
        pricing=pricing,
    )
    assert estimate["available"] is True
    assert estimate["estimated_cost"] == pytest.approx((800 * 0.5 + 200 * 2 + 20 * 8) / 1_000_000)

    partial = {
        "simulated": True,
        "provider": "simulated",
        "usage_source": "simulated_missing",
        "input_tokens": 50,
        "output_tokens": None,
        "total_tokens": None,
    }
    complete = {
        "simulated": True,
        "provider": "simulated",
        "usage_source": "simulated",
        "input_tokens": 10,
        "output_tokens": 2,
        "total_tokens": 12,
    }
    totals = summarize_usage([partial, complete])["totals"]
    tokens = totals["tokens_simulated_known"]
    assert tokens["input_tokens_known"] == 60
    assert tokens["input_tokens_missing_requests"] == 0
    assert tokens["output_tokens_known"] == 2
    assert tokens["output_tokens_missing_requests"] == 1
    assert tokens["total_tokens_known"] == 12
    assert tokens["total_tokens_missing_requests"] == 1
    assert totals["token_usage_unknown_requests"] == 1


def test_missing_usage_is_unknown_not_zero() -> None:
    usage = extract_usage_from_message(SimpleNamespace(usage_metadata={}, response_metadata={}))
    assert usage["usage_source"] == "missing"
    assert usage["usage_complete"] is False
    assert usage["input_tokens"] is None
    assert usage["output_tokens"] is None
    assert usage["total_tokens"] is None
    assert usage["cache_hit_tokens"] is None
    assert usage["reasoning_tokens"] is None


def _pricing() -> PricingTable:
    return PricingTable(
        rules=[
            PriceRule(
                model="model-x",
                currency="USD",
                effective_date="2026-01-01",
                timezone="+08:00",
                source="unit-test rate card (not a vendor quote)",
                input_per_million=2.0,
                output_per_million=8.0,
                cache_hit_per_million=0.5,
                cache_miss_per_million=2.0,
                time_windows=[
                    PriceWindow(
                        name="night",
                        start="00:00",
                        end="08:00",
                        input_per_million=1.0,
                        output_per_million=4.0,
                        cache_hit_per_million=0.25,
                        cache_miss_per_million=1.0,
                    )
                ],
            )
        ]
    )


def test_time_of_day_cache_pricing_and_unknown_usage() -> None:
    pricing = _pricing()
    usage = {
        "input_tokens": 1_000_000,
        "output_tokens": 500_000,
        "total_tokens": 1_500_000,
        "cache_hit_tokens": 200_000,
        "cache_miss_tokens": 800_000,
        "reasoning_tokens": 100_000,
        "usage_source": "provider:usage_metadata",
        "usage_complete": True,
    }
    daytime = datetime(2026, 12, 25, 4, 0, tzinfo=timezone.utc)  # 12:00 +08:00
    night = datetime(2026, 12, 25, 18, 0, tzinfo=timezone.utc)  # 02:00 +08:00
    day_estimate = estimate_request_cost(usage, model="model-x", at=daytime, pricing=pricing)
    night_estimate = estimate_request_cost(usage, model="model-x", at=night, pricing=pricing)
    # Day: 0.2M*0.5 + 0.8M*2.0 + 0.5M*8.0 = 0.10 + 1.60 + 4.00 = 5.70
    assert day_estimate["available"] is True
    assert day_estimate["time_window"] is None
    assert day_estimate["estimated_cost"] == pytest.approx(5.70)
    # Night: 0.2M*0.25 + 0.8M*1.0 + 0.5M*4.0 = 0.05 + 0.80 + 2.00 = 2.85
    assert night_estimate["available"] is True
    assert night_estimate["time_window"] == "night"
    assert night_estimate["estimated_cost"] == pytest.approx(2.85)
    assert day_estimate["cost_basis"] == "token_estimate_not_invoice"
    # Reasoning tokens are a subset of output_tokens and were not added again;
    # if they had been added at the output rate the day estimate would exceed 6.5.
    assert day_estimate["estimated_cost"] < 6.5
    missing = estimate_request_cost(
        {"usage_source": "missing", "input_tokens": None, "output_tokens": None, "total_tokens": None},
        model="model-x",
        at=daytime,
        pricing=pricing,
    )
    assert missing["available"] is False
    assert missing["estimated_cost"] is None
    assert missing["reason"] == "token_usage_missing"


def test_partial_usage_aggregation_keeps_unknown_and_simulated_separate() -> None:
    pricing = _pricing()
    good_usage = {
        "input_tokens": 1_000_000,
        "output_tokens": 500_000,
        "total_tokens": 1_500_000,
        "cache_hit_tokens": 200_000,
        "cache_miss_tokens": 800_000,
        "reasoning_tokens": 100_000,
        "usage_source": "provider:usage_metadata",
        "usage_complete": True,
        "simulated": False,
        "provider": "live",
    }
    at = datetime(2026, 12, 25, 4, 0, tzinfo=timezone.utc)
    good_usage["cost"] = estimate_request_cost(good_usage, model="model-x", at=at, pricing=pricing)
    missing = {
        **good_usage,
        "request_id": "r-missing",
        "usage_source": "missing",
        "usage_complete": False,
        "input_tokens": None,
        "output_tokens": None,
        "total_tokens": None,
        "cache_hit_tokens": None,
        "cache_miss_tokens": None,
        "reasoning_tokens": None,
        "cost": {"available": False, "reason": "token_usage_missing", "estimated_cost": None, "cost_basis": "unknown"},
    }
    sim_usage = {
        "request_id": "r-sim",
        "task_id": "T-1",
        "group": "agent_rag",
        "round": 1,
        "alert_id": "A1",
        "model_alias": "simulated:sim",
        "provider": "simulated",
        "requested_model": "sim",
        "status": "completed",
        "duration_ms": 10,
        "usage_source": "simulated",
        "usage_complete": True,
        "input_tokens": 100,
        "output_tokens": 50,
        "total_tokens": 150,
        "cache_hit_tokens": 10,
        "cache_miss_tokens": 90,
        "reasoning_tokens": 20,
        "simulated": True,
        "cost": {"available": False, "reason": "no_pricing_table", "estimated_cost": None, "cost_basis": "not_available"},
    }
    requests = [
        {**good_usage, "request_id": "r-good", "task_id": "T-2", "group": "agent_rag", "round": 1, "alert_id": "A2", "model_alias": "live:model-x", "provider": "live", "requested_model": "model-x", "status": "completed", "duration_ms": 20},
        {**missing, "task_id": "T-3", "group": "agent_rag", "round": 2, "alert_id": "A3", "model_alias": "live:model-x", "provider": "live", "requested_model": "model-x", "status": "failed", "duration_ms": 5},
        sim_usage,
    ]
    summary = summarize_usage(requests, pricing=pricing, experiment_id="exp")
    totals = summary["totals"]
    assert totals["request_count"] == 3
    assert totals["request_count_real_provider"] == 2
    assert totals["request_count_simulated"] == 1
    assert totals["requests_with_unknown_usage_real"] == 1
    assert totals["token_usage_unknown_requests"] == 1
    assert totals["tokens_real_known"]["total_tokens_known"] == 1_500_000
    assert totals["tokens_simulated_known"]["total_tokens_known"] == 150
    assert totals["estimated_cost_real"]["available"] is False
    assert totals["estimated_cost_real"]["requests_with_estimate"] == 1
    assert totals["estimated_cost_real"]["requests_without_estimate"] == 1
    assert totals["simulated_usage_present"] is True
    assert summary["balance_delta"]["status"] == "not_collected"
    assert summary["provider_settlement"]["status"] == "not_available"
    assert set(summary["by_case"]) == {"A1", "A2", "A3"}
    assert set(summary["by_round"]) == {"1", "2"}
    assert set(summary["by_model"]) == {"simulated:sim", "live:model-x"}
    assert summary["by_experiment"]["exp"]["request_count"] == 3
    assert "r-good" in {item["request_id"] for item in summary["by_request"]}
    # A zero token count is never fabricated for the missing request.
    missing_row = next(item for item in summary["by_request"] if item["request_id"] == "r-missing")
    assert missing_row["input_tokens"] is None and missing_row["usage_complete"] is False


def test_invalid_timezone_is_explicit() -> None:
    with pytest.raises(ValueError, match="Unknown timezone"):
        _resolve_timezone("Not/AZone")
