from __future__ import annotations

import json
from pathlib import Path

import pytest
from benchmarks.run_scenario import build_parser, main
from benchmarks.scenarios.models import ScenarioResult
from benchmarks.scenarios.registry import all_scenarios, get_scenario
from benchmarks.scenarios.sandbox import SandboxManager, SandboxViolation


def test_all_scenarios_have_unique_metadata() -> None:
    scenarios = all_scenarios()
    ids = [scenario.metadata.scenario_id for scenario in scenarios]
    assert len(ids) == 9
    assert len(set(ids)) == len(ids)
    assert {scenario.metadata.category for scenario in scenarios} == {
        "malware",
        "benign",
        "boundary",
    }


def test_scenario_metadata_and_lookup() -> None:
    scenario = get_scenario("S4_ransomware_sim")
    assert scenario.metadata.expected_horizon == 5.0
    assert "T1486" in scenario.metadata.mitre_techniques
    assert get_scenario("B1_benign_archive_build").metadata.mitre_techniques == []
    with pytest.raises(KeyError):
        get_scenario("unknown")


def test_sandbox_rejects_path_traversal(tmp_path: Path) -> None:
    sandbox = SandboxManager(tmp_path / "sandbox", dry_run=True)
    with pytest.raises(SandboxViolation):
        sandbox.path("../outside.txt")


def test_result_serializes_and_ransomware_ratio_is_safe(tmp_path: Path) -> None:
    result = get_scenario("S4_ransomware_sim").execute(
        tmp_path / "sandbox", dry_run=True
    )
    payload = result.to_dict()
    encoded = json.dumps(payload)
    restored = json.loads(encoded)
    assert restored["scenario_id"] == "S4_ransomware_sim"
    assert restored["impact_metrics"]["saved_ratio_pct"] == 0.0
    assert isinstance(result, ScenarioResult)


def test_cleanup_is_idempotent(tmp_path: Path) -> None:
    sandbox_dir = tmp_path / "sandbox"
    sandbox_dir.mkdir()
    (sandbox_dir / "file.txt").write_text("data", encoding="utf-8")
    manager = SandboxManager(sandbox_dir, dry_run=True)
    manager.cleanup()
    manager.cleanup()
    assert not sandbox_dir.exists()


def test_cli_parser_and_dry_run_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    args = build_parser().parse_args(
        ["--scenario", "B2_benign_python_workload", "--dry-run"]
    )
    assert args.scenario == "B2_benign_python_workload"
    output = tmp_path / "results.json"
    assert (
        main(
            [
                "--category",
                "benign",
                "--dry-run",
                "--cooldown",
                "0",
                "--sandbox-dir",
                str(tmp_path / "sandbox"),
                "--output-json",
                str(output),
            ]
        )
        == 0
    )
    assert len(json.loads(output.read_text(encoding="utf-8"))) == 2
    assert "B1_benign_archive_build" in capsys.readouterr().out
