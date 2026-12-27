"""Generate deterministic dev/validation/holdout manifests for existing datasets."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

from tracepilot_agent.splits import build_manifest_for_dataset, write_split_manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", choices=["legacy", "contrastive"], required=True)
    parser.add_argument("--seed", type=int, default=20261225)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    manifest = build_manifest_for_dataset(args.dataset, seed=args.seed)
    write_split_manifest(args.output, manifest)
    counts = {split: len(payload["case_ids"]) for split, payload in manifest["splits"].items()}
    print(json.dumps({
        "output": str(args.output.resolve()),
        "dataset_id": manifest["dataset_id"],
        "seed": args.seed,
        "case_ids_per_split": counts,
        "group_count": manifest["checks"]["group_count"],
        "pair_integrity": manifest["checks"]["pair_integrity"],
        "formal_classification_available": manifest["eligibility"]["formal_classification_available"],
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
