from __future__ import annotations

from benchmarks.scenarios.base import BaseScenario
from benchmarks.scenarios.scenarios import (
    B1BenignArchiveBuild,
    B2BenignPythonWorkload,
    S1DropperPersistence,
    S2DelayedEvasion10s,
    S3DelayedEvasion30s,
    S4RansomwareSim,
    S5TamperingRecon,
    S6OrphanTree,
    S7SlowLowBoundary,
)

SCENARIO_TYPES: tuple[type[BaseScenario], ...] = (
    S1DropperPersistence,
    S2DelayedEvasion10s,
    S3DelayedEvasion30s,
    S4RansomwareSim,
    S5TamperingRecon,
    S6OrphanTree,
    S7SlowLowBoundary,
    B1BenignArchiveBuild,
    B2BenignPythonWorkload,
)


def all_scenarios() -> list[BaseScenario]:
    return [scenario_type() for scenario_type in SCENARIO_TYPES]


def get_scenario(scenario_id: str) -> BaseScenario:
    for scenario in all_scenarios():
        if scenario.metadata.scenario_id == scenario_id:
            return scenario
    raise KeyError(f"Unknown scenario: {scenario_id}")
