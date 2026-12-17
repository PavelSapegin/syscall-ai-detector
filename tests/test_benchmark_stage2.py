from __future__ import annotations

import csv
import json
import shlex
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from benchmarks.orchestrator_ctrl import OrchestratorController
from benchmarks.profiler import CSV_COLUMNS, ResourceProfiler
from benchmarks.run_benchmark import build_parser, match_audit_records
from benchmarks.workload import MacroWorkload
from src.orchestrator.audit import AuditLogger


def test_audit_timings_are_optional(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    logger = AuditLogger(path)
    logger.log_decision(
        target_pid=1,
        image_name="test.exe",
        ppid=0,
        descendant_pids=[],
        horizon=5.0,
        lifetime_s=5.0,
        probability=0.1,
        threshold=0.5,
        verdict="BENIGN",
        action="ALLOWED",
    )
    logger.log_decision(
        target_pid=1,
        image_name="test.exe",
        ppid=0,
        descendant_pids=[],
        horizon=5.0,
        lifetime_s=5.0,
        probability=0.1,
        threshold=0.5,
        verdict="BENIGN",
        action="ALLOWED",
        timings_ms={"hunt_ms": 1.25},
    )
    records = [json.loads(line) for line in path.read_text().splitlines()]
    assert "timings_ms" not in records[0]
    assert records[1]["timings_ms"]["hunt_ms"] == 1.25


def test_macro_workload_fast_cleans_up(tmp_path: Path) -> None:
    result = MacroWorkload().run(tmp_path, fast=True, scale=0.05)
    assert result["files_processed"] > 0
    assert result["subprocesses_spawned"] >= 1
    assert not (tmp_path / "workload_run").exists()


def test_resource_profiler_writes_expected_columns(tmp_path: Path) -> None:
    output = tmp_path / "metrics.csv"
    with ResourceProfiler(output, interval_s=0.03, traces_path=tmp_path / "missing"):
        time.sleep(0.1)
    with output.open(newline="", encoding="utf-8") as file:
        rows = list(csv.DictReader(file))
    assert rows
    assert set(rows[0]) == set(CSV_COLUMNS)
    assert rows[0]["mon_pid"] == ""


def test_resource_profiler_measures_nonzero_process_cpu(tmp_path: Path) -> None:
    import os

    output = tmp_path / "cpu_metrics.csv"
    with ResourceProfiler(output, interval_s=0.05, orch_pid=os.getpid()):
        deadline = time.monotonic() + 2.0
        min_end = time.monotonic() + 0.30
        acc = 0
        while time.monotonic() < deadline:
            burst_end = time.monotonic() + 0.04
            while time.monotonic() < burst_end:
                acc += sum(range(2000))
            time.sleep(0.01)
            if time.monotonic() >= min_end and output.exists():
                with output.open(newline="", encoding="utf-8") as file:
                    if sum(1 for _ in file) >= 4:
                        break
        assert acc > 0

    with output.open(newline="", encoding="utf-8") as file:
        rows = list(csv.DictReader(file))
    assert len(rows) >= 3
    raw_vals = [float(r["orch_cpu_pct_raw"]) for r in rows]
    norm_vals = [float(r["orch_cpu_pct_norm"]) for r in rows]
    assert any(v > 0.0 for v in raw_vals)
    assert any(v > 0.0 for v in norm_vals)


def test_controller_adds_monitor_output(tmp_path: Path) -> None:
    controller = OrchestratorController(
        tmp_path / "traces.jsonl",
        tmp_path / "audit.jsonl",
        tmp_path / "orch.log",
        monitor_cmd="SyscallMonitor.exe --quiet",
    )
    command = controller.monitor_command()
    assert command is not None
    assert "--output=" not in command


def test_audit_matching_uses_descendant_pid() -> None:
    records = [
        {
            "timestamp": "2026-01-01T00:00:01.000",
            "target_pid": 200,
            "descendant_pids": [300],
        },
        {
            "timestamp": "2026-01-01T00:00:03.000",
            "target_pid": 400,
            "descendant_pids": [],
        },
    ]
    matched = match_audit_records(
        records,
        {100, 300},
        "2026-01-01T00:00:00.000",
        "2026-01-01T00:00:02.000",
    )
    assert len(matched) == 1
    assert matched[0]["target_pid"] == 200


def test_stage2_cli_smoke_and_phases() -> None:
    args = build_parser().parse_args(["--smoke", "--phases", "baseline", "scenarios"])
    assert args.smoke is True
    assert args.phases == ["baseline", "scenarios"]


def test_controller_preserves_windows_backslashes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("benchmarks.orchestrator_ctrl.os", SimpleNamespace(name="nt"))
    win_exe = r"C:\Users\vboxuser\SyscallMonitor\bin\Release\net8.0\SyscallMonitor.exe"
    controller = OrchestratorController(
        tmp_path / "traces.jsonl",
        tmp_path / "audit.jsonl",
        tmp_path / "orch.log",
        monitor_cmd=win_exe,
    )
    command = controller.monitor_command()
    assert command is not None
    parsed = shlex.split(command)
    assert parsed[0] == win_exe
    assert not any(arg.startswith("--output") for arg in parsed)


def test_controller_command_pipe_and_dump_flags(tmp_path: Path) -> None:
    stats_out = tmp_path / "traces_stats.json"
    dump_path = tmp_path / "dump.jsonl"

    ctrl_no_dump = OrchestratorController(
        tmp_path / "traces.jsonl",
        tmp_path / "audit.jsonl",
        tmp_path / "orch.log",
        monitor_cmd="echo monitor",
        stats_out_path=stats_out,
    )
    cmd_no_dump = ctrl_no_dump.command()
    assert "--stats-out" in cmd_no_dump
    assert str(stats_out.resolve()) in cmd_no_dump
    assert "--dump-traces" not in cmd_no_dump
    assert "--traces-path" not in cmd_no_dump

    ctrl_with_dump = OrchestratorController(
        tmp_path / "traces.jsonl",
        tmp_path / "audit.jsonl",
        tmp_path / "orch.log",
        monitor_cmd="echo monitor",
        dump_traces_path=dump_path,
        stats_out_path=stats_out,
    )
    cmd_with_dump = ctrl_with_dump.command()
    assert "--dump-traces" in cmd_with_dump
    assert str(dump_path.resolve()) in cmd_with_dump


def test_phase_scenarios_runs_single_global_warmup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import benchmarks.run_benchmark as rb

    class _FakeController:
        def __init__(self, *args: object, **kwargs: object) -> None:
            self.process = None
            self.traces_path = tmp_path / "traces.jsonl"

        def __enter__(self) -> _FakeController:
            return self

        def __exit__(self, *_: object) -> None:
            return None

        @staticmethod
        def collect_traces_stats(*args: object) -> dict[str, int]:
            return {"size_bytes": 0}

    class _FakeProfiler:
        def __init__(self, *args: object, **kwargs: object) -> None:
            return None

        def __enter__(self) -> _FakeProfiler:
            return self

        def __exit__(self, *_: object) -> None:
            return None

    calls: list[tuple[str, bool]] = []

    def _fake_exec(
        scenario: Any,
        sandbox_dir: Path | None,
        phase: Path,
        run_index: int,
        is_warmup: bool,
        dry_run: bool,
    ) -> dict[str, Any]:
        calls.append((scenario.metadata.scenario_id, is_warmup))
        return {"run_index": run_index, "is_warmup": is_warmup}

    monkeypatch.setattr(rb, "_controller", lambda *a, **kw: _FakeController())
    monkeypatch.setattr(rb, "ResourceProfiler", _FakeProfiler)
    monkeypatch.setattr(rb, "_execute_scenario_run", _fake_exec)

    args = rb.build_parser().parse_args(
        [
            "--phases",
            "scenarios",
            "--runs",
            "1",
            "--warmup-runs",
            "1",
            "--cooldown",
            "0",
            "--mock-mode",
        ]
    )
    rb._phase_scenarios(tmp_path, args, tmp_path / "sbx")
    warmups = [c for c in calls if c[1]]
    scored = [c for c in calls if not c[1]]
    assert warmups == [("S1_dropper_persistence", True)]
    assert len(scored) == 9
