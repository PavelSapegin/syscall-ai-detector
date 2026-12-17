"""Lifecycle controller for benchmark orchestrator processes."""

from __future__ import annotations

import contextlib
import os
import shlex
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import psutil


class OrchestratorController:
    """Starts the detector in an isolated process group and stops its tree."""

    def __init__(
        self,
        traces_path: Path,
        audit_log_path: Path,
        log_file_path: Path,
        horizons: list[float] | None = None,
        monitor_cmd: str | None = None,
        mock_mode: bool = False,
        mock_trace: Path | None = None,
        cwd: Path | None = None,
        dump_traces_path: Path | None = None,
        stats_out_path: Path | None = None,
        timer_interval_s: float | None = None,
    ) -> None:
        self.traces_path = traces_path.resolve()
        self.audit_log_path = audit_log_path.resolve()
        self.log_file_path = log_file_path.resolve()
        self.horizons = horizons or [5.0, 10.0, 30.0]
        self.monitor_cmd = monitor_cmd
        self.mock_mode = mock_mode
        self.mock_trace = mock_trace
        self.cwd = cwd or Path.cwd()
        self.dump_traces_path = dump_traces_path.resolve() if dump_traces_path else None
        self.stats_out_path = stats_out_path.resolve() if stats_out_path else None
        self.timer_interval_s = timer_interval_s
        self.process: subprocess.Popen[bytes] | None = None

    def monitor_command(self) -> str | None:
        command = self.monitor_cmd
        if command is None:
            candidates = (
                self.cwd
                / (
                    "SyscallMonitor/bin/Release/net6.0/win-x64/"
                    "publish/SyscallMonitor.exe"
                ),
                self.cwd / "SyscallMonitor/bin/Release/net8.0/SyscallMonitor.exe",
                self.cwd / "SyscallMonitor/bin/Release/net6.0/SyscallMonitor.exe",
                self.cwd / "SyscallMonitor/bin/Debug/net8.0/SyscallMonitor.exe",
                self.cwd / "SyscallMonitor/bin/Debug/net6.0/SyscallMonitor.exe",
            )
            for candidate in candidates:
                if candidate.exists():
                    command = str(candidate.resolve())
                    break
        if command is None:
            return None
        args = shlex.split(command, posix=(os.name != "nt"))
        return shlex.join(args)

    def command(self) -> list[str]:
        command = [
            sys.executable,
            "-m",
            "src.run_orchestrator",
            "--horizons",
            *[str(h) for h in self.horizons],
            "--audit-log",
            str(self.audit_log_path),
            "--log-file",
            str(self.log_file_path),
            "--bypass-admin-check",
        ]
        if self.stats_out_path is not None:
            command.extend(["--stats-out", str(self.stats_out_path)])
        if self.timer_interval_s is not None:
            command.extend(["--timer-interval", str(self.timer_interval_s)])
        if self.mock_mode:
            command.extend(["--mock-mode", "--traces-path", str(self.traces_path)])
            if self.mock_trace:
                command.extend(["--mock-trace", str(self.mock_trace)])
        else:
            if self.dump_traces_path is not None:
                command.extend(["--dump-traces", str(self.dump_traces_path)])
            mon_cmd = self.monitor_command()
            if mon_cmd:
                command.extend(["--monitor-cmd", mon_cmd])
        return command

    def start(self, ready_timeout_s: float = 10.0) -> int:
        to_clean: list[Path] = [self.audit_log_path, self.log_file_path]
        if self.mock_mode:
            to_clean.append(self.traces_path)
        if self.stats_out_path is not None:
            to_clean.append(self.stats_out_path)
        if self.dump_traces_path is not None:
            to_clean.append(self.dump_traces_path)
        for path in to_clean:
            path.unlink(missing_ok=True)
            path.parent.mkdir(parents=True, exist_ok=True)
        kwargs: dict[str, Any] = {
            "cwd": str(self.cwd),
            "stdout": subprocess.DEVNULL,
            "stderr": subprocess.DEVNULL,
        }
        if os.name == "nt":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        else:
            kwargs["start_new_session"] = True
        self.process = subprocess.Popen(self.command(), **kwargs)  # noqa: S603
        deadline = time.monotonic() + ready_timeout_s
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError(
                    f"Orchestrator exited with code {self.process.returncode}"
                )
            if self.log_file_path.exists():
                text = self.log_file_path.read_text(encoding="utf-8", errors="replace")
                if "All orchestrator subsystems active." in text:
                    time.sleep(1.0 if self.mock_mode else 5.0)
                    return self.process.pid
            time.sleep(0.1)
        raise TimeoutError("Orchestrator did not become ready")

    def stop(self) -> None:
        if self.process is None:
            return
        try:
            root = psutil.Process(self.process.pid)
            children = root.children(recursive=True)
        except psutil.Error:
            children = []
        try:
            if self.process.poll() is None:
                if os.name == "nt":
                    self.process.send_signal(
                        getattr(signal, "CTRL_BREAK_EVENT", signal.SIGTERM)
                    )
                else:
                    killpg = getattr(os, "killpg", None)
                    if killpg is not None:
                        killpg(self.process.pid, signal.SIGTERM)
                    else:
                        self.process.terminate()
                self.process.wait(timeout=8.0)
        except (subprocess.TimeoutExpired, OSError):
            with contextlib.suppress(Exception):
                self.process.kill()
        finally:
            for child in children:
                with contextlib.suppress(psutil.Error):
                    if child.is_running():
                        child.kill()
            if children:
                psutil.wait_procs(children, timeout=5.0)
            self.process = None

    def __enter__(self) -> OrchestratorController:
        self.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.stop()

    @staticmethod
    def collect_traces_stats(
        traces_path: Path, duration_sec: float
    ) -> dict[str, float | int]:
        size = traces_path.stat().st_size if traces_path.exists() else 0
        lines = 0
        if traces_path.exists():
            with traces_path.open("rb") as file:
                for _ in file:
                    lines += 1
        duration = max(duration_sec, 1e-9)
        return {
            "size_bytes": size,
            "size_mb": size / (1024 * 1024),
            "line_count": lines,
            "avg_write_mb_min": size / (1024 * 1024) / duration * 60.0,
            "avg_eps": lines / duration,
        }
