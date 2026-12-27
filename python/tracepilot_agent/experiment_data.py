"""Dataset, annotation and pair loading for the resumable experiment harness."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
from typing import Any, Mapping

from .annotation import (
    AnnotationBook,
    LabelRecord,
    annotation_document,
    load_contrastive_annotations,
)
from .answer_isolation import assert_case_input_clean
from .contrastive import (
    CONTRASTIVE_CASES_PATH,
    CONTRASTIVE_LABELS_PATH,
    load_contrastive_labels,
)
from .experiment_config import ExperimentConfig
from .repository import DEFAULT_BENCHMARK_PATH
from .schemas import CaseRecord
from .splits import (
    case_ids_for_split,
    load_split_manifest,
    validate_split_manifest,
    SPLIT_MANIFEST_VERSION,
)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _canonical_case_input(case: CaseRecord) -> dict[str, Any]:
    payload = case.model_dump(mode="json", exclude={"ground_truth"})
    # The random alert id is an input identifier, not semantic data; keep it in
    # task identity but not in the semantic content digest.
    payload.get("alert", {}).pop("id", None)
    return payload


def case_input_sha256(case: CaseRecord) -> str:
    return hashlib.sha256(
        json.dumps(
            _canonical_case_input(case),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()


def _load_pairs_file(path: Path, *, dataset_id: str) -> list[dict[str, Any]]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, Mapping):
        declared = raw.get("dataset_id")
        if declared is not None and str(declared) != dataset_id:
            raise ValueError(
                f"Pairs dataset_id {declared!r} does not match dataset {dataset_id!r}"
            )
        pairs = raw.get("pairs")
    else:
        pairs = raw
    if not isinstance(pairs, list):
        raise ValueError(f"Pairs file {path} must contain a pairs list")
    if not all(isinstance(item, Mapping) for item in pairs):
        raise ValueError(f"Pairs file {path} contains a non-object pair")
    return [dict(item) for item in pairs]


def _load_annotations(
    path: Path,
    *,
    dataset_id: str,
    cases: list[CaseRecord],
) -> tuple[AnnotationBook, list[dict[str, Any]]]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    pairs: list[dict[str, Any]] = []
    if isinstance(raw, Mapping):
        declared = raw.get("dataset_id")
        if declared is None:
            raise ValueError(
                "Annotation file must declare dataset_id; refusing an identity-less label file"
            )
        if str(declared) != dataset_id:
            raise ValueError(
                f"Annotation dataset_id {declared!r} does not match dataset {dataset_id!r}"
            )
    if isinstance(raw, Mapping) and "pairs" in raw and "records" not in raw:
        records = load_contrastive_annotations(raw)
        pairs = [dict(item) for item in raw.get("pairs", [])]
        book = AnnotationBook(records.values(), dataset_id=dataset_id)
    elif isinstance(raw, Mapping) and "records" in raw:
        book = AnnotationBook.from_document(raw, dataset_id=dataset_id)
        pairs = [dict(item) for item in raw.get("pairs", [])] if isinstance(raw.get("pairs"), list) else []
    elif isinstance(raw, list):
        raise ValueError(
            "Annotation file must be a document with dataset_id and records; a bare list is ambiguous"
        )
    else:
        raise ValueError(
            "Annotation file must contain records, a records/pairs document, or V2 pairs"
        )
    # Every case without an explicit record is pending and unscorable for
    # classification, but still runs through execution/citation metrics.
    records = list(book.records())
    known = {record.case_id for record in records}
    for case in cases:
        if case.alert.id not in known:
            records.append(
                LabelRecord(
                    case_id=case.alert.id,
                    label_source="unreviewed",
                    review_status="pending",
                )
            )
    return AnnotationBook(records, dataset_id=dataset_id), pairs


@dataclass
class DatasetBundle:
    dataset_id: str
    cases: list[CaseRecord]
    annotation: AnnotationBook
    pairs: list[dict[str, Any]]
    sources: dict[str, Any] = field(default_factory=dict)
    split_info: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    @property
    def cases_by_id(self) -> dict[str, CaseRecord]:
        return {case.alert.id: case for case in self.cases}

    def case_digest(self) -> str:
        payload = [
            {
                "alert_id": case.alert.id,
                "input_sha256": case_input_sha256(case),
            }
            for case in sorted(self.cases, key=lambda item: item.alert.id)
        ]
        return hashlib.sha256(
            json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

    def annotation_digest(self) -> str:
        payload = self.annotation.document()
        # Restrict to selected cases so a different split does not inherit an
        # unrelated annotation digest.
        selected = {case.alert.id for case in self.cases}
        payload = {
            **payload,
            "records": [item for item in payload["records"] if item["case_id"] in selected],
        }
        return hashlib.sha256(
            json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

    def pairs_digest(self) -> str:
        selected = {case.alert.id for case in self.cases}
        filtered = []
        for pair in self.pairs:
            ids = pair.get("alert_ids") or {}
            if ids.get("base") in selected and ids.get("changed") in selected:
                filtered.append(pair)
        return hashlib.sha256(
            json.dumps(filtered, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()


def load_dataset_bundle(config: ExperimentConfig) -> DatasetBundle:
    """Load, filter and annotate a dataset according to a validated config."""
    raw_annotations_path = config.annotations_path
    raw_pairs_path = config.pairs_path
    manifest_cases_path: Path | None = None
    manifest_labels_path: Path | None = None
    manifest_labels_payload: dict[str, Any] | None = None
    if config.dataset == "legacy":
        raw = json.loads(DEFAULT_BENCHMARK_PATH.read_text(encoding="utf-8"))
        cases = [CaseRecord.model_validate(item) for item in raw["cases"]]
        dataset_id = "legacy-benchmark-v1"
        records = []
        from .annotation import label_record_from_legacy

        for case in cases:
            records.append(label_record_from_legacy(case))
        annotation = AnnotationBook(records, dataset_id=dataset_id)
        pairs: list[dict[str, Any]] = []
        manifest_cases_path = DEFAULT_BENCHMARK_PATH
        sources = {
            "dataset_path": str(DEFAULT_BENCHMARK_PATH.relative_to(DEFAULT_BENCHMARK_PATH.parents[3])),
            "dataset_sha256": _sha256_file(DEFAULT_BENCHMARK_PATH),
            "annotations_sha256": None,
            "pairs_sha256": None,
            "kind": "builtin_legacy",
        }
    elif config.dataset == "contrastive":
        raw = json.loads(CONTRASTIVE_CASES_PATH.read_text(encoding="utf-8"))
        cases = [CaseRecord.model_validate(item) for item in raw["cases"]]
        labels = load_contrastive_labels()
        dataset_id = str(raw.get("dataset_id") or "tracepilot-contrastive-v2")
        annotation = AnnotationBook(
            load_contrastive_annotations(labels).values(), dataset_id=dataset_id
        )
        pairs = [dict(pair) for pair in labels.get("pairs", [])]
        manifest_cases_path = CONTRASTIVE_CASES_PATH
        manifest_labels_path = CONTRASTIVE_LABELS_PATH
        manifest_labels_payload = labels
        sources = {
            "dataset_path": str(CONTRASTIVE_CASES_PATH.relative_to(CONTRASTIVE_CASES_PATH.parents[4])),
            "dataset_sha256": _sha256_file(CONTRASTIVE_CASES_PATH),
            "annotations_path": str(CONTRASTIVE_LABELS_PATH.relative_to(CONTRASTIVE_LABELS_PATH.parents[4])),
            "annotations_sha256": _sha256_file(CONTRASTIVE_LABELS_PATH),
            "pairs_sha256": _sha256_file(CONTRASTIVE_LABELS_PATH),
            "kind": "builtin_contrastive",
        }
    else:
        dataset_path = Path(str(config.dataset_path)).expanduser().resolve()
        raw = json.loads(dataset_path.read_text(encoding="utf-8"))
        raw_cases = raw.get("cases") if isinstance(raw, Mapping) else raw
        if not isinstance(raw_cases, list):
            raise ValueError("Custom dataset JSON must be a list or an object with a cases list")
        cases = [CaseRecord.model_validate(item) for item in raw_cases]
        dataset_id = str(
            raw.get("dataset_id")
            if isinstance(raw, Mapping) and raw.get("dataset_id")
            else dataset_path.stem
        )
        raw_annotations_path = config.annotations_path
        if raw_annotations_path:
            annotation_path = Path(raw_annotations_path).expanduser().resolve()
            annotation, pairs = _load_annotations(
                annotation_path, dataset_id=dataset_id, cases=cases
            )
            manifest_labels_path = annotation_path
            manifest_labels_payload = {"pairs": list(pairs)}
        else:
            # Embedded ground_truth, when present, becomes draft only; it is
            # never treated as approved merely because a file included it.
            records = []
            from .annotation import label_record_from_legacy

            for case in cases:
                record = label_record_from_legacy(case)
                records.append(record)
            annotation = AnnotationBook(records, dataset_id=dataset_id)
            pairs = []
        if config.pairs_path:
            pairs_path = Path(config.pairs_path).expanduser().resolve()
            pairs = _load_pairs_file(pairs_path, dataset_id=dataset_id)
            if manifest_labels_path is None:
                manifest_labels_path = pairs_path
        if manifest_labels_path is not None:
            manifest_labels_payload = {"pairs": list(pairs)}
        manifest_cases_path = dataset_path
        sources = {
            "dataset_path": str(dataset_path),
            "dataset_sha256": _sha256_file(dataset_path),
            "annotations_path": (
                str(Path(raw_annotations_path).expanduser().resolve())
                if raw_annotations_path
                else None
            ),
            "annotations_sha256": (
                _sha256_file(Path(raw_annotations_path).expanduser().resolve())
                if raw_annotations_path
                else None
            ),
            "pairs_sha256": (
                _sha256_file(Path(config.pairs_path).expanduser().resolve())
                if config.pairs_path
                else None
            ),
            "kind": "custom",
        }

    # Verify IDs and labels.
    case_ids = [case.alert.id for case in cases]
    if len(case_ids) != len(set(case_ids)):
        raise ValueError("Dataset contains duplicate alert IDs")
    for case in cases:
        # Shared model-visible validation for built-in, custom and imported
        # cases: nested scoring metadata is rejected before any model call.
        assert_case_input_clean(case)
    for record in annotation.records():
        if record.case_id not in set(case_ids):
            # Annotation for a case outside the dataset is an integrity error,
            # not silently ignored.
            raise ValueError(f"Annotation references unknown case_id: {record.case_id}")

    split_info: dict[str, Any] = {"manifest": None, "split": config.split, "selected_case_ids": case_ids}
    if config.split_manifest:
        manifest_path = Path(config.split_manifest).expanduser().resolve()
        manifest = load_split_manifest(manifest_path)
        validation = validate_split_manifest(
            manifest,
            cases=cases,
            dataset_id=dataset_id,
            cases_path=manifest_cases_path,
            labels_payload=manifest_labels_payload,
            labels_path=manifest_labels_path,
        )
        selected_ids = case_ids_for_split(manifest, config.split)
        unknown = selected_ids - set(case_ids)
        if unknown:
            raise ValueError(f"Split manifest contains unknown case IDs: {sorted(unknown)}")
        cases = [case for case in cases if case.alert.id in selected_ids]
        case_ids = [case.alert.id for case in cases]
        pairs = [
            pair
            for pair in pairs
            if all(alert_id in set(case_ids) for alert_id in (pair.get("alert_ids") or {}).values())
        ]
        split_info = {
            "manifest": {
                "path": str(manifest_path),
                "sha256": _sha256_file(manifest_path),
                "schema_version": manifest.get("schema_version", SPLIT_MANIFEST_VERSION),
                "seed": manifest.get("seed"),
                "eligibility": manifest.get("eligibility"),
                "checks": manifest.get("checks"),
                "validated": validation["ok"],
                "split_counts": validation["split_counts"],
            },
            "split": config.split,
            "selected_case_ids": case_ids,
        }

    if not cases:
        raise ValueError("Selected dataset is empty")

    if config.pair_limit is not None:
        if not pairs:
            raise ValueError("pair_limit requires a dataset with pair definitions")
        if config.pair_limit > len(pairs):
            raise ValueError(
                f"pair_limit={config.pair_limit} exceeds available pairs ({len(pairs)})"
            )
        chosen_pairs = pairs[: config.pair_limit]
        chosen_ids = {
            str(alert_id)
            for pair in chosen_pairs
            for alert_id in (pair.get("alert_ids") or {}).values()
        }
        cases = [case for case in cases if case.alert.id in chosen_ids]
        pairs = chosen_pairs
    elif config.case_limit is not None:
        if config.case_limit > len(cases):
            raise ValueError(
                f"case_limit={config.case_limit} exceeds available cases ({len(cases)})"
            )
        cases = cases[: config.case_limit]
        selected_ids = {case.alert.id for case in cases}
        pairs = [
            pair
            for pair in pairs
            if all(alert_id in selected_ids for alert_id in (pair.get("alert_ids") or {}).values())
        ]

    # Order cases by pair order for stable drills when pairs are present.
    if pairs:
        order = []
        for pair in pairs:
            for side in ("base", "changed"):
                alert_id = str((pair.get("alert_ids") or {}).get(side) or "")
                if alert_id and alert_id not in order:
                    order.append(alert_id)
        order.extend(case.alert.id for case in cases if case.alert.id not in order)
        by_id = {case.alert.id: case for case in cases}
        cases = [by_id[alert_id] for alert_id in order if alert_id in by_id]

    split_info["selected_case_ids"] = [case.alert.id for case in cases]
    return DatasetBundle(
        dataset_id=dataset_id,
        cases=cases,
        annotation=annotation,
        pairs=pairs,
        sources=sources,
        split_info=split_info,
        notes=[],
    )
