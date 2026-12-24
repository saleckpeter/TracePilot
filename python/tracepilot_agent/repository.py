from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

from .schemas import BenchmarkFile, CaseRecord, unique_events

if TYPE_CHECKING:
    from .store import TracePilotStore


PACKAGE_DIR = Path(__file__).resolve().parent
DEFAULT_BENCHMARK_PATH = PACKAGE_DIR / "data" / "benchmark.json"


class CaseRepository:
    def __init__(
        self,
        path: str | Path = DEFAULT_BENCHMARK_PATH,
        store: "TracePilotStore | None" = None,
        *,
        require_labels: bool = True,
    ):
        self.path = Path(path)
        self.store = store
        self.require_labels = require_labels
        self._cases: dict[str, CaseRecord] = {}

    def load(self) -> None:
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        if self.require_labels:
            benchmark = BenchmarkFile.model_validate(raw)
            loaded = benchmark.cases
        else:
            loaded = [CaseRecord.model_validate(item) for item in raw.get("cases", [])]
            identifiers = [case.alert.id for case in loaded]
            if len(identifiers) != len(set(identifiers)):
                raise ValueError("Case IDs must be unique")
        self._cases = {case.alert.id: case for case in loaded}
        if self.store is not None:
            for case in self.store.list_cases():
                self._cases.setdefault(case.alert.id, case)

    def get(self, alert_id: str) -> CaseRecord:
        if not self._cases:
            self.load()
        try:
            return self._cases[alert_id]
        except KeyError as error:
            raise KeyError(f"Unknown alert_id: {alert_id}") from error

    def list(self) -> list[CaseRecord]:
        if not self._cases:
            self.load()
        return list(self._cases.values())

    def add(self, case: CaseRecord) -> CaseRecord:
        if not self._cases:
            self.load()
        if case.alert.id in self._cases:
            raise ValueError(f"Case already exists: {case.alert.id}")
        case.events = unique_events(case.events)
        self._cases[case.alert.id] = case
        if self.store is not None:
            self.store.save_case(case)
        return case

    @property
    def case_count(self) -> int:
        return len(self.list())
