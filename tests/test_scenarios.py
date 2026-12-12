from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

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


def _make_fake_worker_scenario(wait_sec: float, audit_wait_sec: float) -> Any:
    from benchmarks.scenarios.base import BaseScenario
    from benchmarks.scenarios.models import MetricValue, ScenarioMetadata

    class _FakeOrphanScenario(BaseScenario):
        post_root_exit_wait_sec = wait_sec
        post_death_audit_wait_sec = audit_wait_sec
        metadata = ScenarioMetadata(
            "TEST_orphan",
            "Test orphan tracking",
            "malware",
            [],
            5.0,
        )

        def run_actions(self, sandbox: SandboxManager) -> dict[str, MetricValue]:
            return {}

        def dry_run_metrics(self) -> dict[str, MetricValue]:
            return {}

    return _FakeOrphanScenario()


def _patch_worker_popen(monkeypatch: pytest.MonkeyPatch, worker_py: Path) -> None:
    import subprocess
    import sys

    import benchmarks.scenarios.base as base_mod

    real_popen = subprocess.Popen

    def fake_popen(cmd: list[str], *args: Any, **kwargs: Any) -> Any:
        if "benchmarks.scenarios.worker" in cmd:
            return real_popen([sys.executable, str(worker_py)], *args, **kwargs)
        return real_popen(cmd, *args, **kwargs)

    monkeypatch.setattr(base_mod.subprocess, "Popen", fake_popen)


def test_execute_orphan_exits_early_and_excludes_audit_wait(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Grace loop breaks immediately when orphan exits; audit wait not in duration."""
    import time

    sandbox_dir = tmp_path / "sbx_early"
    result_file = sandbox_dir / ".TEST_orphan.result.json"
    worker_py = tmp_path / "worker_early.py"
    worker_py.write_text(
        f"""
import json, subprocess, sys, time
from pathlib import Path
subprocess.Popen(
    [sys.executable, "-c", "import time; time.sleep(0.45)"],
    cwd={str(sandbox_dir)!r},
)
time.sleep(0.15)
Path({str(result_file)!r}).write_text(json.dumps({{"ok": True}}), encoding="utf-8")
""",
        encoding="utf-8",
    )
    _patch_worker_popen(monkeypatch, worker_py)

    scenario = _make_fake_worker_scenario(wait_sec=5.0, audit_wait_sec=0.3)
    t0 = time.monotonic()
    try:
        result = scenario.execute(sandbox_dir, timeout_sec=10.0)
    finally:
        scenario.cleanup(sandbox_dir)
    wall_elapsed = time.monotonic() - t0

    assert wall_elapsed < 3.0
    assert len(result.spawned_pids) >= 1
    assert result.surviving_pids_after_end == []
    assert 0.35 <= result.duration_sec < 2.0
    assert wall_elapsed - result.duration_sec >= 0.25


def test_execute_detects_and_cleans_surviving_orphan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Surviving orphan past grace_deadline is reported and then killed on cleanup."""
    import contextlib
    import time

    import psutil

    sandbox_dir = tmp_path / "sbx_survive"
    worker_py = tmp_path / "worker_survive.py"
    worker_py.write_text(
        f"""
import subprocess, sys, time
subprocess.Popen(
    [sys.executable, "-c", "import time; time.sleep(2.5)"],
    cwd={str(sandbox_dir)!r},
)
time.sleep(0.15)
""",
        encoding="utf-8",
    )
    _patch_worker_popen(monkeypatch, worker_py)

    scenario = _make_fake_worker_scenario(wait_sec=0.25, audit_wait_sec=0.3)
    try:
        result = scenario.execute(sandbox_dir, timeout_sec=10.0)
        assert len(result.surviving_pids_after_end) >= 1
        assert set(result.surviving_pids_after_end).issubset(set(result.spawned_pids))
    finally:
        scenario.cleanup(sandbox_dir)

    deadline = time.monotonic() + 2.0
    still_alive: list[int] = []
    while time.monotonic() < deadline:
        still_alive = []
        for pid in result.surviving_pids_after_end:
            with contextlib.suppress(psutil.NoSuchProcess, psutil.AccessDenied):
                if psutil.Process(pid).status() != psutil.STATUS_ZOMBIE:
                    still_alive.append(pid)
        if not still_alive:
            break
        time.sleep(0.05)
    assert still_alive == []


@pytest.mark.skipif(os.name != "nt", reason="Windows named mmap")
def test_progress_channel_survives_child_kill(tmp_path: Path) -> None:
    """Progress written by child via shared memory is readable after process.kill()."""
    import subprocess
    import sys
    import time

    from benchmarks.scenarios.sandbox import ProgressChannel

    channel = ProgressChannel(create=True)
    worker_py = tmp_path / "shm_worker.py"
    worker_py.write_text(
        f"""
import sys, time
sys.path.insert(0, {str(Path.cwd())!r})
from benchmarks.scenarios.sandbox import ProgressChannel

ch = ProgressChannel(name={channel.name!r}, create=False)
ch.update("recon_commands_executed", 3)
ch.update("stages_completed", 2)
time.sleep(10)
""",
        encoding="utf-8",
    )

    try:
        proc = subprocess.Popen([sys.executable, str(worker_py)])
        deadline = time.monotonic() + 3.0
        data: dict[str, Any] = {}
        while time.monotonic() < deadline:
            data = channel.read()
            if data.get("stages_completed") == 2:
                break
            time.sleep(0.02)
        assert data.get("recon_commands_executed") == 3
        assert data.get("stages_completed") == 2

        proc.kill()
        proc.wait(timeout=2.0)

        after_kill = channel.read()
        assert after_kill == {
            "recon_commands_executed": 3,
            "stages_completed": 2,
        }
    finally:
        channel.close(unlink=True)


def test_progress_channel_noop_on_posix() -> None:
    """On non-Windows platforms ProgressChannel safely acts as a no-op."""
    if os.name == "nt":
        pytest.skip("POSIX no-op check")
    from benchmarks.scenarios.sandbox import ProgressChannel

    ch = ProgressChannel(create=True)
    ch.update("stages_completed", 3)
    assert ch.read() == {}
    ch.close(unlink=True)


def test_s1_and_s5_actual_metrics_on_abort_with_and_without_progress(
    tmp_path: Path,
) -> None:
    """S1 and S5 return progress counts when given and default to 0 without."""
    s1 = get_scenario("S1_dropper_persistence")
    s5 = get_scenario("S5_tampering_recon")

    s1_dir = tmp_path / "sbx_s1"
    s1_dir.mkdir()
    assert s1.actual_metrics_on_abort(s1_dir)["stages_completed"] == 0
    assert (
        s1.actual_metrics_on_abort(s1_dir, progress={"stages_completed": 4})[
            "stages_completed"
        ]
        == 4
    )

    s5_dir = tmp_path / "sbx_s5"
    s5_dir.mkdir()
    assert s5.actual_metrics_on_abort(s5_dir)["recon_commands_executed"] == 0
    assert (
        s5.actual_metrics_on_abort(s5_dir, progress={"recon_commands_executed": 3})[
            "recon_commands_executed"
        ]
        == 3
    )
