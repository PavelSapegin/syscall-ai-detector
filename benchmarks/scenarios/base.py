from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
import time
from abc import ABC, abstractmethod
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from benchmarks.scenarios.models import MetricValue, ScenarioMetadata, ScenarioResult
from benchmarks.scenarios.sandbox import (
    ProgressChannel,
    SandboxManager,
    default_sandbox_root,
)

psutil: Any = None
try:
    import psutil as _psutil

    psutil = _psutil
except ImportError:  # pragma: no cover - only affects incomplete environments
    pass


def _utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class BaseScenario(ABC):
    metadata: ScenarioMetadata
    post_root_exit_wait_sec = 0.0
    post_death_audit_wait_sec = 0.4
    uses_progress_channel = False
    sandbox_purpose = "temp"

    def __init__(self) -> None:
        self._manager: SandboxManager | None = None

    def default_sandbox_dir(self) -> Path:
        return default_sandbox_root(self.sandbox_purpose, self.metadata.scenario_id)

    def setup(self, sandbox_dir: Path) -> None:
        SandboxManager(sandbox_dir).cleanup()
        sandbox_dir.mkdir(parents=True, exist_ok=True)

    def execute(
        self,
        sandbox_dir: Path,
        dry_run: bool = False,
        timeout_sec: float = 45.0,
    ) -> ScenarioResult:
        started_utc = _utc_now()
        started_mono = time.monotonic()
        manager = SandboxManager(sandbox_dir, dry_run=dry_run)
        self._manager = manager
        if dry_run:
            computed_metrics = self.dry_run_metrics()
            ended_utc = _utc_now()
            return self._result(
                started_utc,
                started_mono,
                ended_utc,
                None,
                [],
                False,
                [],
                computed_metrics,
            )

        manager.prepare()
        result_path = manager.path(f".{self.metadata.scenario_id}.result.json")
        result_path.unlink(missing_ok=True)
        progress_channel = (
            ProgressChannel(create=True) if self.uses_progress_channel else None
        )
        env = os.environ.copy()
        env["SYSCALL_BENCH_HTTP_URL"] = manager.local_http_url
        if progress_channel is not None:
            env["SYSCALL_BENCH_PROGRESS_SHM"] = progress_channel.name
        command = [
            sys.executable,
            "-m",
            "benchmarks.scenarios.worker",
            "--scenario",
            self.metadata.scenario_id,
            "--sandbox-dir",
            str(sandbox_dir),
            "--result-file",
            str(result_path),
        ]
        try:
            process = subprocess.Popen(command, env=env)  # noqa: S603
            manager.register_pid(process.pid)
            observed_pids: set[int] = {process.pid}

            def _poll_tree() -> set[int]:
                alive = manager.process_tree()
                for pid in alive:
                    observed_pids.add(pid)
                    manager.register_pid(pid)
                return alive

            deadline = time.monotonic() + timeout_sec
            while process.poll() is None and time.monotonic() < deadline:
                _poll_tree()
                time.sleep(0.05)
            timed_out = process.poll() is None
            if timed_out:
                if psutil is None:
                    raise RuntimeError(
                        "psutil is required for timed-out scenario cleanup"
                    )
                for pid in _poll_tree():
                    with contextlib.suppress(psutil.NoSuchProcess, psutil.AccessDenied):
                        psutil.Process(pid).kill()
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=5.0)
            if not timed_out and self.post_root_exit_wait_sec > 0:
                grace_deadline = time.monotonic() + self.post_root_exit_wait_sec
                while time.monotonic() < grace_deadline:
                    alive = _poll_tree()
                    if not alive:
                        break
                    time.sleep(0.05)
            ended_mono = time.monotonic()
            ended_utc = _utc_now()
            surviving = sorted(_poll_tree())
            if (
                not timed_out
                and not surviving
                and self.post_death_audit_wait_sec > 0
                and (
                    self.post_root_exit_wait_sec > 0
                    or process.returncode not in (0, None)
                )
            ):
                time.sleep(self.post_death_audit_wait_sec)
            spawned = sorted(observed_pids - {process.pid})
            metrics: dict[str, MetricValue] = {}
            if result_path.exists():
                try:
                    metrics = json.loads(result_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    metrics = {}
            final_metrics = (
                metrics
                if result_path.exists()
                else self.actual_metrics_on_abort(
                    sandbox_dir,
                    progress=(
                        progress_channel.read()
                        if progress_channel is not None
                        else None
                    ),
                )
            )
            return self._result(
                started_utc,
                started_mono,
                ended_utc,
                process.pid,
                spawned,
                not timed_out and process.returncode not in (0, None),
                surviving,
                final_metrics,
                ended_mono=ended_mono,
            )
        finally:
            if progress_channel is not None:
                progress_channel.close(unlink=True)

    def actual_metrics_on_abort(
        self,
        sandbox_dir: Path,
        progress: dict[str, MetricValue] | None = None,
    ) -> dict[str, MetricValue]:
        """Compute actual impact metrics from disk/registry when worker is killed."""
        return {}

    @abstractmethod
    def run_actions(self, sandbox: SandboxManager) -> dict[str, MetricValue]:
        """Run the real Windows scenario inside the worker process."""

    @abstractmethod
    def dry_run_metrics(self) -> dict[str, MetricValue]:
        """Return deterministic metrics without Windows side effects."""

    def cleanup(self, sandbox_dir: Path) -> None:
        if self._manager is None:
            SandboxManager(sandbox_dir).cleanup()
        else:
            self._manager.cleanup()

    def _result(
        self,
        started_utc: str,
        started_mono: float,
        ended_utc: str,
        root_pid: int | None,
        spawned_pids: list[int],
        terminated_externally: bool,
        surviving_pids: list[int],
        metrics: dict[str, MetricValue],
        ended_mono: float | None = None,
    ) -> ScenarioResult:
        return ScenarioResult(
            scenario_id=self.metadata.scenario_id,
            name=self.metadata.name,
            category=self.metadata.category,
            mitre_techniques=self.metadata.mitre_techniques,
            expected_horizon=self.metadata.expected_horizon,
            t_start_utc=started_utc,
            t_start_monotonic=started_mono,
            t_end_utc=ended_utc,
            duration_sec=max(
                0.0,
                (ended_mono if ended_mono is not None else time.monotonic())
                - started_mono,
            ),
            root_pid=root_pid,
            spawned_pids=spawned_pids,
            terminated_externally=terminated_externally,
            surviving_pids_after_end=surviving_pids,
            impact_metrics=metrics,
        )
