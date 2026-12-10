"""CLI runner for Stage 2 benchmark phases."""

# isort: skip_file

from __future__ import annotations

import argparse
import contextlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import psutil
from benchmarks.orchestrator_ctrl import OrchestratorController
from benchmarks.profiler import ResourceProfiler
from benchmarks.scenarios.registry import all_scenarios, get_scenario
from benchmarks.workload import MacroWorkload


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run Syscall AI Stage 2 benchmarks")
    parser.add_argument(
        "--phases",
        nargs="+",
        choices=["baseline", "overhead", "scenarios"],
        default=["baseline", "overhead", "scenarios"],
    )
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--warmup-runs", type=int, default=1)
    parser.add_argument("--idle-sec", type=float, default=60.0)
    parser.add_argument("--cooldown", type=float, default=4.0)
    parser.add_argument("--scenarios", nargs="+", default=None)
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--monitor-cmd", default=None)
    parser.add_argument("--sandbox-dir", type=Path)
    parser.add_argument("--output-dir", type=Path, default=Path("out/benchmarks"))
    parser.add_argument("--keep-traces", action="store_true")
    parser.add_argument("--mock-mode", action="store_true")
    parser.add_argument("--timer-interval", type=float, default=0.5)
    return parser


def _utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _run_dir(output_dir: Path) -> Path:
    path = output_dir / datetime.now().strftime("run_%Y%m%d_%H%M%S")
    path.mkdir(parents=True, exist_ok=True)
    return path


def _env_info(args: argparse.Namespace) -> dict[str, Any]:
    commit = ""
    git = shutil.which("git")
    if git:
        with contextlib.suppress(OSError, subprocess.CalledProcessError):
            commit = subprocess.run(  # noqa: S603
                [git, "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
    offset = datetime.now().astimezone().utcoffset()
    cli_args = {
        key: str(value) if isinstance(value, Path) else value
        for key, value in vars(args).items()
    }
    return {
        "os": platform.platform(),
        "python": platform.python_version(),
        "logical_cpu_count": psutil.cpu_count(logical=True),
        "physical_cpu_count": psutil.cpu_count(logical=False),
        "ram_total_mb": psutil.virtual_memory().total / (1024 * 1024),
        "timezone": str(datetime.now().astimezone().tzinfo),
        "utc_offset_sec": offset.total_seconds() if offset else 0,
        "git_commit": commit,
        "cli_args": cli_args,
    }


def match_audit_records(
    records: list[dict[str, Any]],
    pids: set[int],
    start_utc: str,
    end_utc: str,
) -> list[dict[str, Any]]:
    """Match audit records by any observed tree PID and ISO timestamp window."""

    def parse_timestamp(value: str) -> datetime | None:
        try:
            normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
            parsed = datetime.fromisoformat(normalized)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=datetime.now().astimezone().tzinfo)
        return parsed.astimezone(UTC)

    start = parse_timestamp(start_utc)
    end = parse_timestamp(end_utc)
    matched = []
    for record in records:
        timestamp = str(record.get("timestamp", ""))
        target = record.get("target_pid")
        descendants = set(record.get("descendant_pids", []))
        parsed_timestamp = parse_timestamp(timestamp)
        in_window = (
            start is None
            or end is None
            or (parsed_timestamp is not None and start <= parsed_timestamp <= end)
        )
        if in_window and (target in pids or bool(descendants.intersection(pids))):
            matched.append(record)
    return matched


def _load_audit(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    records = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return records


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False), encoding="utf-8")


def _run_workloads(
    sandbox: Path, output: Path, runs: int, warmups: int, fast: bool
) -> None:
    results: list[dict[str, Any]] = []
    workload = MacroWorkload()
    for is_warmup, count in ((True, warmups), (False, runs)):
        for index in range(count):
            result = workload.run(sandbox, fast=fast)
            result.update({"run_index": index, "is_warmup": is_warmup})
            results.append(result)
            time.sleep(3.0)
    _write_json(output, results)


def _phase_baseline(root: Path, args: argparse.Namespace, sandbox: Path) -> None:
    phase = root / "baseline"
    phase.mkdir()
    idle = phase / "idle_metrics.csv"
    with ResourceProfiler(idle, traces_path=phase / "traces.jsonl"):
        time.sleep(args.idle_sec)
    _run_workloads(
        sandbox,
        phase / "macro_workload.json",
        args.runs,
        args.warmup_runs,
        args.smoke,
    )


def _controller(
    root: Path, args: argparse.Namespace, phase_name: str
) -> OrchestratorController:
    phase = root / phase_name
    phase.mkdir(parents=True, exist_ok=True)
    return OrchestratorController(
        traces_path=phase / "traces.jsonl",
        audit_log_path=phase / "audit.jsonl",
        log_file_path=phase / "orchestrator.log",
        monitor_cmd=args.monitor_cmd,
        mock_mode=args.mock_mode,
        dump_traces_path=(phase / "traces.jsonl" if args.keep_traces else None),
        stats_out_path=phase / "traces_stats.json",
        timer_interval_s=args.timer_interval,
    )


def _finalize_traces_artifacts(
    phase: Path,
    controller: OrchestratorController,
    args: argparse.Namespace,
    started: float,
) -> None:
    stats_path = phase / "traces_stats.json"
    if not stats_path.exists():
        dump_path = getattr(controller, "dump_traces_path", None)
        fallback = (
            controller.traces_path
            if args.mock_mode
            else (dump_path or controller.traces_path)
        )
        _write_json(
            stats_path,
            controller.collect_traces_stats(fallback, time.monotonic() - started),
        )
    if not args.keep_traces and controller.traces_path.exists():
        for _ in range(5):
            try:
                controller.traces_path.unlink(missing_ok=True)
                break
            except PermissionError:
                time.sleep(0.2)


def _phase_overhead(root: Path, args: argparse.Namespace, sandbox: Path) -> None:
    phase = root / "overhead"
    controller = _controller(root, args, "overhead")
    started = time.monotonic()
    with controller:
        with ResourceProfiler(
            phase / "idle_metrics.csv",
            orch_pid=controller.process.pid if controller.process else None,
            traces_path=(
                getattr(controller, "dump_traces_path", None)
                if args.keep_traces
                else None
            ),
        ):
            time.sleep(args.idle_sec)
        _run_workloads(
            sandbox,
            phase / "macro_workload.json",
            args.runs,
            args.warmup_runs,
            args.smoke,
        )
    _finalize_traces_artifacts(phase, controller, args, started)


def _execute_scenario_run(
    scenario: Any,
    sandbox_dir: Path | None,
    phase: Path,
    run_index: int,
    is_warmup: bool,
    dry_run: bool,
) -> dict[str, Any]:
    scenario_root = (
        sandbox_dir / scenario.metadata.scenario_id
        if sandbox_dir is not None
        else scenario.default_sandbox_dir()
    )
    scenario.setup(scenario_root)
    start_utc = _utc_now()
    start_local = datetime.now().astimezone().isoformat()
    try:
        result = scenario.execute(scenario_root, dry_run=dry_run)
    finally:
        scenario.cleanup(scenario_root)
    end_utc = _utc_now()
    pids = {result.root_pid or -1, *result.spawned_pids}
    return {
        "run_index": run_index,
        "is_warmup": is_warmup,
        "scenario_result": result.to_dict(),
        "t_start_utc": start_utc,
        "t_start_local": start_local,
        "t_end_utc": end_utc,
        "t_observed_death_utc": end_utc,
        "t_observed_death_local": datetime.now().astimezone().isoformat(),
        "external_ttn_sec": result.duration_sec,
        "all_pids_observed": sorted(pids - {-1}),
        "surviving_pids_after_end": result.surviving_pids_after_end,
        "matched_audit_records": match_audit_records(
            _load_audit(phase / "audit.jsonl"),
            pids,
            start_utc,
            end_utc,
        ),
    }


def _phase_scenarios(
    root: Path, args: argparse.Namespace, sandbox: Path | None
) -> None:
    phase = root / "scenarios"
    controller = _controller(root, args, "scenarios")
    selected = [
        get_scenario(item)
        for item in (
            args.scenarios or [s.metadata.scenario_id for s in all_scenarios()]
        )
    ]
    raw: list[dict[str, Any]] = []
    started = time.monotonic()
    with (
        controller,
        ResourceProfiler(
            phase / "attacks_metrics.csv",
            orch_pid=controller.process.pid if controller.process else None,
            traces_path=(
                getattr(controller, "dump_traces_path", None)
                if args.keep_traces
                else None
            ),
        ),
    ):
        if args.warmup_runs > 0:
            warmup_scenario = get_scenario("S1_dropper_persistence")
            for w_idx in range(args.warmup_runs):
                raw.append(
                    _execute_scenario_run(
                        warmup_scenario,
                        sandbox,
                        phase,
                        w_idx,
                        True,
                        args.mock_mode,
                    )
                )
                time.sleep(args.cooldown)

        for scenario in selected:
            for run_index in range(args.runs):
                raw.append(
                    _execute_scenario_run(
                        scenario,
                        sandbox,
                        phase,
                        run_index,
                        False,
                        args.mock_mode,
                    )
                )
                time.sleep(args.cooldown)
    _write_json(phase / "runs_raw.json", raw)
    _finalize_traces_artifacts(phase, controller, args, started)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.smoke:
        args.idle_sec = 15.0
        args.warmup_runs = 0
        args.runs = 1
    sandbox = args.sandbox_dir or (
        Path(r"C:\BenchSandbox")
        if os.name == "nt"
        else Path(tempfile.gettempdir()) / "bench_sandbox"
    )
    root = _run_dir(args.output_dir)
    _write_json(root / "env_info.json", _env_info(args))
    for phase in args.phases:
        if phase == "baseline":
            _phase_baseline(root, args, sandbox)
        elif phase == "overhead":
            _phase_overhead(root, args, sandbox)
        else:
            _phase_scenarios(root, args, args.sandbox_dir)
    print(root)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
