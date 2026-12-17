from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Literal

ScenarioCategory = Literal["malware", "benign", "boundary"]
MetricValue = int | float | str | bool


@dataclass(frozen=True)
class ScenarioMetadata:
    scenario_id: str
    name: str
    category: ScenarioCategory
    mitre_techniques: list[str]
    expected_horizon: float | None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass
class ScenarioResult:
    scenario_id: str
    name: str
    category: ScenarioCategory
    mitre_techniques: list[str]
    expected_horizon: float | None
    t_start_utc: str
    t_start_monotonic: float
    t_end_utc: str
    duration_sec: float
    root_pid: int | None
    spawned_pids: list[int]
    terminated_externally: bool
    surviving_pids_after_end: list[int]
    impact_metrics: dict[str, MetricValue]

    def to_dict(self) -> dict[str, object]:
        return asdict(self)
