from __future__ import annotations

import csv
import json
import time
from pathlib import Path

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
    result = MacroWorkload().run(tmp_path, fast=True)
    assert result["files_processed"] > 0
    assert result["subprocesses_spawned"] == 8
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


def test_controller_adds_monitor_output(tmp_path: Path) -> None:
    controller = OrchestratorController(
        tmp_path / "traces.jsonl",
        tmp_path / "audit.jsonl",
        tmp_path / "orch.log",
        monitor_cmd="SyscallMonitor.exe --quiet",
    )
    command = controller.monitor_command()
    assert command is not None
    assert "--output=" in command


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
