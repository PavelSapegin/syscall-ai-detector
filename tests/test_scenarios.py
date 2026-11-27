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


def test_abort_metrics_and_sandbox_purposes(tmp_path: Path) -> None:
    s2 = get_scenario("S2_delayed_evasion_10s")
    s3 = get_scenario("S3_delayed_evasion_30s")
    s4 = get_scenario("S4_ransomware_sim")
    s7 = get_scenario("S7_slow_and_low_boundary")

    assert s4.sandbox_purpose == "userdocs"
    assert "SyscallBench_Ransomware" in str(s4.default_sandbox_dir())
    assert "SyscallBench" in str(s2.default_sandbox_dir())

    sbx = tmp_path / "SyscallBench_test"
    sbx.mkdir()
    assert s2.actual_metrics_on_abort(sbx)["malicious_phase_started"] is False
    assert s2.actual_metrics_on_abort(sbx)["dropped_files_count"] == 0
    assert s3.actual_metrics_on_abort(sbx)["malicious_phase_started"] is False
    assert s3.actual_metrics_on_abort(sbx)["dropped_files_count"] == 0
    assert s7.actual_metrics_on_abort(sbx)["malicious_phase_completed"] is False

    # S4 partial encryption abort check
    s4_dir = tmp_path / "SyscallBench_Ransomware"
    s4.setup(s4_dir)
    target = s4_dir / "ransomware_target"
    first_file = next(target.iterdir())
    first_file.rename(first_file.with_suffix(".locked"))
    aborted = s4.actual_metrics_on_abort(s4_dir)
    assert aborted["files_encrypted"] == 1
    assert aborted["files_saved"] == 499

    # B2 early abort check
    b2 = get_scenario("B2_benign_python_workload")
    b2_dir = tmp_path / "SyscallBench_B2"
    (b2_dir / "json").mkdir(parents=True)
    (b2_dir / "csv").mkdir(parents=True)
    (b2_dir / "json" / "data_00.json").write_text("{}", encoding="utf-8")
    (b2_dir / "csv" / "data_00.csv").write_text("a,b\n", encoding="utf-8")
    b2_aborted = b2.actual_metrics_on_abort(b2_dir)
    assert b2_aborted["files_processed"] == 2
    assert b2_aborted["completed_cleanly"] is False

    # S6 orphan abort check
    s6 = get_scenario("S6_orphan_tree")
    s6_dir = tmp_path / "SyscallBench_S6"
    s6_dir.mkdir()
    assert s6.actual_metrics_on_abort(s6_dir)["dropped_files_count"] == 0
    (s6_dir / "orphan_payload.ps1").write_text("x", encoding="utf-8")
    assert s6.actual_metrics_on_abort(s6_dir)["dropped_files_count"] == 1
