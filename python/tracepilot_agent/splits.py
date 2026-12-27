"""Leakage-aware development/validation/holdout manifests with fixed seeds.

Groups are built from contrastive pairs and optional source metadata
(event-chain id, source file, scenario family).  Cases that are exact or near
duplicates of one another are put in the same group.  A group is never split
across manifests, and both sides of a contrastive pair always travel together.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Iterable, Mapping, Sequence

from .contrastive import CONTRASTIVE_CASES_PATH, CONTRASTIVE_LABELS_PATH, load_contrastive_labels
from .repository import DEFAULT_BENCHMARK_PATH
from .schemas import CaseRecord


SPLITS = ("dev", "validation", "holdout")
GROUP_FIELDS = ("event_chain_id", "source_file", "scenario_family")
SPLIT_MANIFEST_VERSION = "tracepilot-split-manifest/1.0"


class SplitError(ValueError):
    pass


class _UnionFind:
    def __init__(self, items: Iterable[str]):
        self.parent = {item: item for item in items}

    def find(self, item: str) -> str:
        parent = self.parent[item]
        while parent != self.parent[parent]:
            parent = self.parent[parent]
        while item != parent:
            nxt = self.parent[item]
            self.parent[item] = parent
            item = nxt
        return parent

    def union(self, first: str, second: str) -> None:
        root_a, root_b = self.find(first), self.find(second)
        if root_a == root_b:
            return
        # Deterministic choice keeps manifests stable across runs and platforms.
        if root_a > root_b:
            root_a, root_b = root_b, root_a
        self.parent[root_b] = root_a


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _tokens(case: CaseRecord) -> set[str]:
    text = "\n".join(
        [
            case.alert.title,
            case.alert.description,
            *(
                f"{event.source}\n{event.message}\n{event.raw}\n"
                + json.dumps(event.details, ensure_ascii=False, sort_keys=True)
                for event in case.events
            ),
        ]
    ).casefold()
    return set(re.findall(r"[a-z0-9_]+|[\u4e00-\u9fff]", text))


def _jaccard(left: set[str], right: set[str]) -> float:
    if not left and not right:
        return 1.0
    union = left | right
    return len(left & right) / len(union) if union else 1.0


def _pair_groups(labels: Mapping[str, Any] | None) -> dict[str, str]:
    mapping: dict[str, str] = {}
    if not labels:
        return mapping
    for pair in labels.get("pairs", []):
        pair_id = str(pair.get("pair_id") or "")
        for side in ("base", "changed"):
            case_id = str((pair.get("alert_ids") or {}).get(side) or "")
            if case_id:
                mapping[case_id] = f"pair:{pair_id}"
    return mapping


def _group_tags(metadata: Mapping[str, Any] | None) -> dict[str, dict[str, str]]:
    if not metadata:
        return {}
    raw = metadata.get("groups") or metadata.get("cases") or {}
    if not isinstance(raw, Mapping):
        return {}
    result: dict[str, dict[str, str]] = {}
    for case_id, tags in raw.items():
        if isinstance(tags, Mapping):
            result[str(case_id)] = {
                field: str(tags[field])
                for field in GROUP_FIELDS
                if tags.get(field) not in (None, "")
            }
    return result


def _build_groups(
    cases: Sequence[CaseRecord],
    *,
    pair_groups: Mapping[str, str],
    group_tags: Mapping[str, Mapping[str, str]],
    near_threshold: float,
) -> tuple[dict[str, str], list[dict[str, str]], list[dict[str, str]]]:
    ids = [case.alert.id for case in cases]
    uf = _UnionFind(ids)
    group_basis: dict[str, set[str]] = {case_id: set() for case_id in ids}
    # Pair members are one indivisible group.
    pair_members: dict[str, list[str]] = defaultdict(list)
    for case_id in ids:
        if case_id in pair_groups:
            pair_members[pair_groups[case_id]].append(case_id)
            group_basis[case_id].add("pair_id")
    for members in pair_members.values():
        if len(members) > 1:
            for member in members[1:]:
                uf.union(members[0], member)
    # Any shared event chain, source file or scenario family must stay together.
    for field in GROUP_FIELDS:
        buckets: dict[str, list[str]] = defaultdict(list)
        for case_id in ids:
            value = (group_tags.get(case_id) or {}).get(field)
            if value:
                buckets[value].append(case_id)
                group_basis[case_id].add(field)
        for members in buckets.values():
            if len(members) > 1:
                for member in members[1:]:
                    uf.union(members[0], member)
    # Exact duplicate case inputs (excluding the random alert id).
    exact: dict[str, list[str]] = defaultdict(list)
    for case in cases:
        payload = case.model_dump(mode="json", exclude={"ground_truth"})
        payload["alert"].pop("id", None)
        exact[_sha256_bytes(json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode())].append(case.alert.id)
    exact_duplicates: list[dict[str, str]] = []
    for members in exact.values():
        if len(members) > 1:
            for member in members[1:]:
                uf.union(members[0], member)
                group_basis[member].add("exact_duplicate")
            exact_duplicates.append({"case_ids": members})
    # Near duplicates are linked too.  Preserve contrastive pairs as intended
    # near duplicates in the same group, not as accidental leakage.
    token_sets = {case.alert.id: _tokens(case) for case in cases}
    near_pairs: list[dict[str, Any]] = []
    for index, left in enumerate(ids):
        for right in ids[index + 1 :]:
            score = _jaccard(token_sets[left], token_sets[right])
            if score >= near_threshold:
                uf.union(left, right)
                group_basis[left].add("near_duplicate")
                group_basis[right].add("near_duplicate")
                near_pairs.append(
                    {"case_ids": [left, right], "jaccard": round(score, 4)}
                )
    groups: dict[str, list[str]] = defaultdict(list)
    for case_id in ids:
        groups[uf.find(case_id)].append(case_id)
    normalized: dict[str, str] = {}
    group_descriptions: list[dict[str, Any]] = []
    for index, members in enumerate(sorted(groups.values(), key=lambda m: min(m))):
        key = f"G-{index + 1:04d}"
        for member in members:
            normalized[member] = key
        group_descriptions.append(
            {
                "group_key": key,
                "case_ids": sorted(members),
                "basis": sorted(set().union(*(group_basis[m] for m in members)))
                if members
                else [],
            }
        )
    return normalized, exact_duplicates, near_pairs


def _assign_groups(
    group_keys: Sequence[str],
    *,
    seed: int,
    ratios: Mapping[str, float],
) -> dict[str, list[str]]:
    if set(ratios) != set(SPLITS):
        raise SplitError(f"ratios must define exactly {SPLITS}")
    if any(value < 0 for value in ratios.values()) or sum(ratios.values()) <= 0:
        raise SplitError("split ratios must be non-negative and sum to a positive number")
    if len(group_keys) < 3:
        raise SplitError("at least three indivisible groups are needed for dev/validation/holdout")
    normalized = {key: ratio / sum(ratios.values()) for key, ratio in ratios.items()}
    # Hash-based ordering is deterministic across Python versions and platforms.
    ordered = sorted(
        group_keys,
        key=lambda key: hashlib.sha256(f"{seed}:{key}".encode("utf-8")).hexdigest(),
    )
    # Guarantee a non-empty dev/validation/holdout when three groups exist.
    counts = {
        split: max(1, int(round(len(ordered) * normalized[split])))
        for split in SPLITS
    }
    while sum(counts.values()) > len(ordered):
        largest = max(SPLITS, key=lambda s: (normalized[s], -SPLITS.index(s)))
        counts[largest] -= 1
    while sum(counts.values()) < len(ordered):
        largest = max(SPLITS, key=lambda s: normalized[s])
        counts[largest] += 1
    if any(value < 1 for value in counts.values()):
        raise SplitError("could not assign at least one group to every split")
    result: dict[str, list[str]] = {}
    start = 0
    for split in SPLITS:
        result[split] = ordered[start : start + counts[split]]
        start += counts[split]
    return result


def build_split_manifest(
    *,
    dataset_id: str,
    cases: Sequence[CaseRecord],
    cases_path: Path,
    labels_payload: Mapping[str, Any] | None = None,
    labels_path: Path | None = None,
    metadata: Mapping[str, Any] | None = None,
    seed: int = 20261225,
    ratios: Mapping[str, float] | None = None,
    near_threshold: float = 0.92,
    eligibility_note: str = "",
) -> dict[str, Any]:
    """Build a self-contained manifest and verify group/pair invariants."""
    ratios = ratios or {"dev": 0.6, "validation": 0.2, "holdout": 0.2}
    if not cases:
        raise SplitError("dataset has no cases")
    ids = [case.alert.id for case in cases]
    if len(ids) != len(set(ids)):
        raise SplitError("dataset has duplicate case IDs")
    pair_groups = _pair_groups(labels_payload)
    group_tags = _group_tags(metadata)
    group_of, exact_duplicates, near_pairs = _build_groups(
        cases,
        pair_groups=pair_groups,
        group_tags=group_tags,
        near_threshold=near_threshold,
    )
    all_group_keys = sorted(set(group_of.values()))
    assigned = _assign_groups(all_group_keys, seed=seed, ratios=ratios)
    split_of_group = {
        group_key: split for split, keys in assigned.items() for group_key in keys
    }
    splits: dict[str, Any] = {}
    for split in SPLITS:
        split_case_ids = sorted(
            case_id for case_id in ids if split_of_group[group_of[case_id]] == split
        )
        splits[split] = {
            "case_ids": split_case_ids,
            "group_keys": sorted(
                {group_of[case_id] for case_id in split_case_ids}
            ),
        }
    case_split = {
        case_id: split_of_group[group_of[case_id]] for case_id in ids
    }
    pair_checks: list[dict[str, Any]] = []
    for pair in (labels_payload or {}).get("pairs", []):
        members = [
            str((pair.get("alert_ids") or {}).get(side) or "")
            for side in ("base", "changed")
        ]
        if all(members):
            same = len({case_split.get(member) for member in members}) == 1
            pair_checks.append(
                {"pair_id": str(pair.get("pair_id") or ""), "same_split": same}
            )
    pair_integrity = all(item["same_split"] for item in pair_checks)
    cross_group = [
        item for item in near_pairs if group_of[item["case_ids"][0]] != group_of[item["case_ids"][1]]
    ]
    cross_split_groups = [
        item for item in exact_duplicates
        if len({group_of[item_id] for item_id in item["case_ids"]}) > 1
    ]
    checks = {
        "case_count": len(ids),
        "group_count": len(all_group_keys),
        "all_cases_assigned_once": sum(len(s["case_ids"]) for s in splits.values()) == len(ids),
        "all_splits_non_empty": all(s["case_ids"] for s in splits.values()),
        "pair_count": len(pair_checks),
        "pair_integrity": pair_integrity,
        "cross_split_pair_count": sum(not item["same_split"] for item in pair_checks),
        "cross_split_near_duplicate_count": len(cross_group),
        "cross_split_exact_duplicate_count": len(cross_split_groups),
        "exact_duplicate_groups": exact_duplicates,
        "near_duplicate_pairs": near_pairs,
    }
    if any(value for key, value in checks.items() if key.startswith("cross_split_")):
        raise SplitError(f"split invariant failed: {checks}")

    labels_review_status = "unavailable"
    if labels_payload:
        labels_review_status = str(
            labels_payload.get("label_status")
            or (
                "draft"
                if any(
                    str(pair.get("review_status")) == "draft_unreviewed"
                    for pair in labels_payload.get("pairs", [])
                )
                else "unknown"
            )
        )
    manifest = {
        "schema_version": SPLIT_MANIFEST_VERSION,
        "dataset_id": dataset_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "seed": seed,
        "algorithm": (
            "Union cases by contrastive pair, event_chain_id/source_file/scenario_family, "
            "exact duplicates and Jaccard near-duplicates >= threshold; sort group keys by "
            "sha256(f'{seed}:{group_key}'); assign contiguous ratio counts with every split non-empty."
        ),
        "near_duplicate_threshold": near_threshold,
        "ratios": dict(ratios),
        "source": {
            "cases_path": cases_path.name,
            "cases_sha256": _sha256_file(cases_path),
            "labels_path": labels_path.name if labels_path else None,
            "labels_sha256": _sha256_file(labels_path) if labels_path else None,
        },
        "grouping": {
            "basis": [
                "pair_id (both sides always together)",
                *GROUP_FIELDS,
                "exact_duplicate",
                "near_duplicate",
            ],
            "case_to_group": group_of,
            "groups": sorted(
                (
                    {"group_key": key, "case_ids": sorted(m for m, g in group_of.items() if g == key)}
                    for key in all_group_keys
                ),
                key=lambda item: item["group_key"],
            ),
        },
        "splits": splits,
        "checks": checks,
        "eligibility": {
            "labels_review_status": labels_review_status,
            "formal_classification_available": False,
            "note": eligibility_note
            or (
                "This is an engineering split manifest. A holdout split is not an "
                "independent blind holdout for formal model quality unless every label "
                "is approved by the required human review and the split was fixed before "
                "seeing predictions."
            ),
        },
    }
    return manifest


def load_pairs_and_cases_for_dataset(dataset: str) -> tuple[str, Path, list[CaseRecord], dict[str, Any] | None, Path | None]:
    if dataset == "legacy":
        raw = json.loads(DEFAULT_BENCHMARK_PATH.read_text(encoding="utf-8"))
        cases = [CaseRecord.model_validate(item) for item in raw["cases"]]
        return "legacy-benchmark-v1", DEFAULT_BENCHMARK_PATH, cases, None, None
    if dataset == "contrastive":
        raw = json.loads(CONTRASTIVE_CASES_PATH.read_text(encoding="utf-8"))
        cases = [CaseRecord.model_validate(item) for item in raw["cases"]]
        labels = load_contrastive_labels()
        return str(raw.get("dataset_id") or "contrastive"), CONTRASTIVE_CASES_PATH, cases, labels, CONTRASTIVE_LABELS_PATH
    raise ValueError("dataset must be legacy or contrastive")


def build_manifest_for_dataset(
    dataset: str,
    *,
    seed: int = 20261225,
    ratios: Mapping[str, float] | None = None,
) -> dict[str, Any]:
    dataset_id, cases_path, cases, labels, labels_path = load_pairs_and_cases_for_dataset(dataset)
    manifest = build_split_manifest(
        dataset_id=dataset_id,
        cases=cases,
        cases_path=cases_path,
        labels_payload=labels,
        labels_path=labels_path,
        seed=seed,
        ratios=ratios,
    )
    if dataset == "contrastive" or dataset == "legacy":
        manifest["eligibility"]["formal_classification_available"] = False
        manifest["eligibility"]["note"] = (
            "Existing regression labels are still provisional (contrastive: draft_unreviewed / "
            "mapped to draft; legacy: draft benchmark labels). This partition is an engineering "
            "split, not an independent approved holdout or evidence of model quality."
        )
    return manifest


def write_split_manifest(path: Path, manifest: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


def load_split_manifest(path: Path) -> dict[str, Any]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if raw.get("schema_version") != SPLIT_MANIFEST_VERSION:
        raise SplitError("Unsupported split manifest schema")
    return raw


def case_ids_for_split(manifest: Mapping[str, Any], split: str) -> set[str]:
    if split == "full":
        return {
            case_id
            for payload in manifest["splits"].values()
            for case_id in payload["case_ids"]
        }
    if split not in manifest["splits"]:
        raise SplitError(f"split must be full or one of {sorted(manifest['splits'])}")
    return set(manifest["splits"][split]["case_ids"])


def validate_split_manifest(
    manifest: Mapping[str, Any],
    *,
    cases: Sequence[CaseRecord],
    dataset_id: str | None = None,
    cases_path: Path | None = None,
    labels_payload: Mapping[str, Any] | None = None,
    labels_path: Path | None = None,
) -> dict[str, Any]:
    """Validate split integrity from actual files/data, not self-reported checks."""
    errors: list[str] = []
    if manifest.get("schema_version") != SPLIT_MANIFEST_VERSION:
        raise SplitError("Unsupported split manifest schema")
    ids = [case.alert.id for case in cases]
    if len(ids) != len(set(ids)):
        raise SplitError("Dataset has duplicate case IDs")
    id_set = set(ids)
    if dataset_id is not None and str(manifest.get("dataset_id")) != str(dataset_id):
        errors.append(
            f"split manifest dataset_id {manifest.get('dataset_id')!r} does not match {dataset_id!r}"
        )
    source = manifest.get("source") or {}
    if cases_path is not None:
        expected_cases = source.get("cases_sha256")
        actual_cases = _sha256_file(Path(cases_path))
        if not expected_cases or expected_cases != actual_cases:
            errors.append("split manifest cases_sha256 does not match actual cases file")
    if labels_path is not None:
        expected_labels = source.get("labels_sha256")
        actual_labels = _sha256_file(Path(labels_path))
        if expected_labels != actual_labels:
            errors.append("split manifest labels_sha256 does not match actual labels file")
    if labels_payload is not None and labels_path is not None and not source.get("labels_sha256"):
        errors.append("split manifest does not freeze labels_sha256 while labels were supplied")

    splits = manifest.get("splits")
    if not isinstance(splits, Mapping):
        errors.append("split manifest has no splits object")
        splits = {}
    split_of_case: dict[str, str] = {}
    for split in SPLITS:
        payload = splits.get(split)
        if not isinstance(payload, Mapping) or not isinstance(payload.get("case_ids"), list):
            errors.append(f"split {split!r} lacks a case_ids list")
            continue
        for case_id in payload.get("case_ids", []):
            case_id = str(case_id)
            if case_id not in id_set:
                errors.append(f"split {split!r} contains unknown case_id {case_id!r}")
            if case_id in split_of_case:
                errors.append(
                    f"case {case_id!r} is assigned to both {split_of_case[case_id]!r} and {split!r}"
                )
            else:
                split_of_case[case_id] = split
    missing = sorted(id_set - set(split_of_case))
    if missing:
        errors.append(f"split manifest does not assign {len(missing)} cases: {missing[:5]}")
    extra_splits = sorted(set(splits) - set(SPLITS))
    if extra_splits:
        errors.append(f"split manifest contains unexpected split names: {extra_splits}")
    if any(not ((splits.get(split) or {}).get("case_ids")) for split in SPLITS):
        errors.append("dev/validation/holdout must all be non-empty in a frozen split manifest")

    grouping = manifest.get("grouping") or {}
    case_to_group = grouping.get("case_to_group") if isinstance(grouping, Mapping) else None
    if not isinstance(case_to_group, Mapping):
        errors.append("split manifest lacks grouping.case_to_group")
        case_to_group = {}
    else:
        missing_group = sorted(id_set - {str(key) for key in case_to_group})
        if missing_group:
            errors.append(f"grouping.case_to_group lacks {len(missing_group)} cases")
        group_to_split: dict[str, str] = {}
        for case_id in ids:
            group = case_to_group.get(case_id)
            assigned = split_of_case.get(case_id)
            if group is None or assigned is None:
                continue
            previous = group_to_split.setdefault(str(group), assigned)
            if previous != assigned:
                errors.append(
                    f"group {group!r} is split across {previous!r} and {assigned!r}"
                )

    if labels_payload:
        pairs = labels_payload.get("pairs")
        if not isinstance(pairs, list):
            errors.append("labels_payload has no pairs list")
            pairs = []
        for pair in pairs:
            alert_ids = pair.get("alert_ids") or {}
            base_id = str(alert_ids.get("base") or "")
            changed_id = str(alert_ids.get("changed") or "")
            if base_id not in id_set or changed_id not in id_set:
                continue
            if split_of_case.get(base_id) != split_of_case.get(changed_id):
                errors.append(
                    f"pair {pair.get('pair_id')!r} has sides in different splits"
                )
            if base_id in case_to_group and changed_id in case_to_group and (
                case_to_group.get(base_id) != case_to_group.get(changed_id)
            ):
                errors.append(
                    f"pair {pair.get('pair_id')!r} has sides in different groups"
                )
    if errors:
        raise SplitError("; ".join(errors))
    return {
        "ok": True,
        "case_count": len(ids),
        "split_counts": {
            split: sum(1 for value in split_of_case.values() if value == split)
            for split in SPLITS
        },
        "case_to_split": split_of_case,
    }
