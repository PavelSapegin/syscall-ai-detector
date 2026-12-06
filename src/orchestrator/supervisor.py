"""Monitor supervisor and watchdog for SyscallMonitor process."""

from __future__ import annotations

import contextlib
import logging
import os
import shlex
import subprocess
import threading
import time
from pathlib import Path
from typing import IO

logger = logging.getLogger("orchestrator.supervisor")


def _split_command(command_str: str) -> list[str]:
    """Split command string while preserving Windows backslashes."""
    if os.name == "nt":
        parts = shlex.split(command_str, posix=False)
        cleaned: list[str] = []
        for part in parts:
            if len(part) >= 2 and part[0] == part[-1] and part[0] in ("'", '"'):
                cleaned.append(part[1:-1])
            else:
                cleaned.append(part)
        return cleaned
    return shlex.split(command_str)


class MonitorSupervisor:
    """Manages SyscallMonitor lifecycle with automatic watchdog restart."""

    def __init__(
        self,
        command: str | None = None,
        working_dir: Path | None = None,
        restart_cooldown_s: float = 2.0,
        use_stdout_pipe: bool = False,
        exclude_pids: set[int] | None = None,
    ) -> None:
        self.command_str = command
        self.working_dir = working_dir or Path.cwd()
        self.restart_cooldown_s = restart_cooldown_s
        self.use_stdout_pipe = use_stdout_pipe
        self.exclude_pids: set[int] = set(exclude_pids) if exclude_pids else set()

        self.process: subprocess.Popen[bytes] | None = None
        self._stop_requested = threading.Event()
        self._watchdog_thread: threading.Thread | None = None
        self._stderr_thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._stream_cond = threading.Condition(self._lock)
        self._generation = 0
        self.restart_count = 0

    def _resolve_default_command(self) -> list[str]:
        """Resolve SyscallMonitor command and apply stdout/exclude-pid flags."""
        if self.command_str:
            cmd = _split_command(self.command_str)
        else:
            # Check candidate paths for compiled C# binary (net8.0 and net6.0 win-x64)
            candidates = [
                Path(
                    "SyscallMonitor/bin/Release/net6.0/win-x64/publish/SyscallMonitor.exe"
                ),
                Path("SyscallMonitor/bin/Release/net8.0/SyscallMonitor.exe"),
                Path("SyscallMonitor/bin/Release/net6.0/SyscallMonitor.exe"),
                Path("SyscallMonitor/bin/Debug/net8.0/SyscallMonitor.exe"),
                Path("SyscallMonitor/bin/Debug/net6.0/SyscallMonitor.exe"),
                Path("SyscallMonitor/bin/Release/net8.0/SyscallMonitor"),
                Path("SyscallMonitor/bin/Release/net6.0/SyscallMonitor"),
                Path("SyscallMonitor/bin/Debug/net8.0/SyscallMonitor"),
                Path("SyscallMonitor/bin/Debug/net6.0/SyscallMonitor"),
            ]
            resolved_cmd: list[str] | None = None
            for candidate in candidates:
                if candidate.exists():
                    resolved_cmd = [str(candidate.resolve())]
                    break

            cmd = resolved_cmd or [
                "dotnet",
                "run",
                "--project",
                "SyscallMonitor/SyscallMonitor.csproj",
                "--no-build",
            ]

        if self.use_stdout_pipe:
            cmd = self._apply_pipe_flags(cmd)
        return cmd

    def _apply_pipe_flags(self, cmd: list[str]) -> list[str]:
        """Strip file --output args and append --stdout and --exclude-pid flags."""
        filtered: list[str] = []
        skip_next = False
        for arg in cmd:
            if skip_next:
                skip_next = False
                continue
            low = arg.lower()
            if low == "--output":
                skip_next = True
                continue
            if low.startswith("--output="):
                continue
            filtered.append(arg)

        if not any(a.lower() == "--stdout" for a in filtered):
            filtered.append("--stdout")

        existing_excluded: set[str] = set()
        for idx, arg in enumerate(filtered):
            low = arg.lower()
            if low.startswith("--exclude-pid="):
                existing_excluded.add(arg.split("=", 1)[1].strip())
            elif low == "--exclude-pid" and idx + 1 < len(filtered):
                existing_excluded.add(filtered[idx + 1].strip())

        for pid in sorted(self.exclude_pids):
            if str(pid) not in existing_excluded:
                filtered.append(f"--exclude-pid={pid}")

        return filtered

    def _drain_stderr(self, proc: subprocess.Popen[bytes]) -> None:
        """Drain subprocess stderr continuously to prevent pipe buffer deadlock."""
        stderr = proc.stderr
        if stderr is None:
            return
        try:
            while True:
                raw_line = stderr.readline()
                if not raw_line:
                    break
                text = raw_line.decode("utf-8", errors="replace").strip()
                if not text:
                    continue
                low = text.lower()
                if any(
                    word in low
                    for word in ("error", "fail", "warn", "ошиб", "предупрежд")
                ):
                    logger.warning("Monitor stderr: %s", text)
                else:
                    logger.info("Monitor stderr: %s", text)
        except (OSError, ValueError):
            pass

    def _spawn(self) -> bool:
        """Spawn the monitor subprocess (caller must hold self._lock)."""
        cmd = self._resolve_default_command()
        logger.info("Spawning monitor process: %s", " ".join(cmd))
        try:
            proc = subprocess.Popen(  # noqa: S603
                cmd,
                cwd=str(self.working_dir),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            self.process = proc
            self._generation += 1
            self._stream_cond.notify_all()
            self._stderr_thread = threading.Thread(
                target=self._drain_stderr,
                args=(proc,),
                name=f"MonitorStderrThread-{self._generation}",
                daemon=True,
            )
            self._stderr_thread.start()
            logger.info("Monitor started successfully (PID: %d)", proc.pid)
            return True
        except FileNotFoundError as e:
            logger.error("Failed to find executable for monitor: %s", e)
            return False
        except Exception as e:
            logger.error("Error starting monitor process: %s", e)
            return False

    def wait_for_stdout(
        self, last_generation: int, timeout_s: float = 0.5
    ) -> tuple[int, IO[bytes] | None]:
        """Wait for a newer monitor generation with an open stdout stream."""
        deadline = time.monotonic() + timeout_s
        with self._stream_cond:
            while not self._stop_requested.is_set():
                if (
                    self._generation > last_generation
                    and self.process is not None
                    and self.process.stdout is not None
                ):
                    return self._generation, self.process.stdout
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return last_generation, None
                self._stream_cond.wait(timeout=remaining)
            return self._generation, None

    def _watchdog_loop(self) -> None:
        """Watchdog loop to monitor and auto-restart process if it crashes."""
        logger.info("Monitor watchdog started.")
        while not self._stop_requested.is_set():
            if self._stop_requested.wait(1.0):
                break

            needs_restart = False
            with self._lock:
                if self.process is None:
                    continue

                returncode = self.process.poll()
                if returncode is not None and not self._stop_requested.is_set():
                    self.restart_count += 1
                    logger.warning(
                        "Monitor PID %s died with code %s! Restart #%d...",
                        self.process.pid,
                        returncode,
                        self.restart_count,
                    )
                    needs_restart = True

            if needs_restart:
                if self._stop_requested.wait(self.restart_cooldown_s):
                    break
                with self._lock:
                    if not self._stop_requested.is_set():
                        self._spawn()

    def start(self) -> bool:
        """Start the monitor and the supervisor watchdog thread."""
        with self._lock:
            self._stop_requested.clear()
            if not self._spawn():
                return False

            self._watchdog_thread = threading.Thread(
                target=self._watchdog_loop,
                name="MonitorWatchdogThread",
                daemon=True,
            )
            self._watchdog_thread.start()
            return True

    def stop(self, timeout_s: float = 5.0) -> None:
        """Gracefully stop the monitor and watchdog thread."""
        logger.info("Stopping monitor supervisor...")
        self._stop_requested.set()

        with self._stream_cond:
            proc = self.process
            if proc is not None:
                try:
                    if proc.poll() is None:
                        logger.info("Sending termination to monitor PID %d", proc.pid)
                        proc.terminate()
                        proc.wait(timeout=timeout_s)
                except subprocess.TimeoutExpired:
                    logger.warning(
                        "Monitor did not exit in %0.1fs, killing forcibly...",
                        timeout_s,
                    )
                    with contextlib.suppress(Exception):
                        proc.kill()
                        proc.wait(timeout=2.0)
                except Exception as e:
                    logger.error("Error stopping monitor: %s", e)
                finally:
                    for pipe in (proc.stdout, proc.stderr):
                        if pipe is not None:
                            with contextlib.suppress(Exception):
                                pipe.close()
                    self.process = None
            self._stream_cond.notify_all()

        if self._watchdog_thread and self._watchdog_thread.is_alive():
            self._watchdog_thread.join(timeout=2.0)
        if self._stderr_thread and self._stderr_thread.is_alive():
            self._stderr_thread.join(timeout=1.0)
        logger.info("Monitor supervisor stopped.")

    @property
    def is_alive(self) -> bool:
        with self._lock:
            return self.process is not None and self.process.poll() is None
