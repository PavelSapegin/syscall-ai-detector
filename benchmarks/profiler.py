"""Low-overhead system and process resource profiler."""

from __future__ import annotations

import contextlib
import csv
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psutil

CSV_COLUMNS = [
    "timestamp_utc",
    "timestamp_local",
    "elapsed_s",
    "sys_cpu_pct",
    "sys_ram_used_mb",
    "sys_ram_pct",
    "sys_disk_read_mb_s",
    "sys_disk_write_mb_s",
    "orch_pid",
    "orch_cpu_pct_raw",
    "orch_cpu_pct_norm",
    "orch_ram_rss_mb",
    "orch_io_read_mb_s",
    "orch_io_write_mb_s",
    "mon_pid",
    "mon_cpu_pct_raw",
    "mon_cpu_pct_norm",
    "mon_ram_rss_mb",
    "mon_io_read_mb_s",
    "mon_io_write_mb_s",
    "traces_size_bytes",
]


def _utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class ResourceProfiler:
    """Samples host and selected process metrics in a daemon thread."""

    def __init__(
        self,
        csv_path: Path,
        interval_s: float = 0.5,
        orch_pid: int | None = None,
        monitor_name: str = "SyscallMonitor.exe",
        traces_path: Path | None = None,
    ) -> None:
        self.csv_path = csv_path
        self.interval_s = interval_s
        self.orch_pid = orch_pid
        self.monitor_name = monitor_name.lower()
        self.traces_path = traces_path
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._started = 0.0
        self._last_sample = 0.0
        self._last_disk: tuple[int, int] | None = None
        self._last_io: dict[int, tuple[int, int]] = {}
        self._process_cache: dict[int, psutil.Process] = {}

    def _find_monitor(self) -> int | None:
        if self.orch_pid is not None:
            try:
                parent = psutil.Process(self.orch_pid)
                for child in parent.children(recursive=True):
                    if child.name().lower() == self.monitor_name:
                        return child.pid
            except (psutil.Error, OSError):
                pass
        for process in psutil.process_iter(["pid", "name"]):
            try:
                if (process.info.get("name") or "").lower() == self.monitor_name:
                    return process.pid
            except psutil.Error:
                continue
        return None

    def _get_cached_process(self, pid: int) -> psutil.Process:
        process = self._process_cache.get(pid)
        if process is None:
            process = psutil.Process(pid)
            # Warm up per-process CPU counters once for subsequent interval=None calls
            process.cpu_percent(interval=None)
            self._process_cache[pid] = process
        return process

    def _process_values(self, pid: int | None, logical_cpus: int) -> list[Any]:
        if pid is None:
            return [None, 0.0, 0.0, 0.0, 0.0, 0.0]
        try:
            process = self._get_cached_process(pid)
            raw = process.cpu_percent(interval=None)
            memory = process.memory_info().rss / (1024 * 1024)
            io_fn = getattr(process, "io_counters", None)
            if callable(io_fn):
                io = io_fn()
                read_bytes = io.read_bytes
                write_bytes = io.write_bytes
            else:
                read_bytes = 0
                write_bytes = 0
            return [pid, raw, raw / logical_cpus, memory, read_bytes, write_bytes]
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            self._process_cache.pop(pid, None)
            return [None, 0.0, 0.0, 0.0, 0.0, 0.0]

    def _sample(self, writer: csv.DictWriter[str]) -> None:
        logical = max(1, psutil.cpu_count(logical=True) or 1)
        virtual = psutil.virtual_memory()
        disk = psutil.disk_io_counters()
        now = time.monotonic()
        elapsed = max(now - self._last_sample, self.interval_s)
        self._last_sample = now
        monitor_pid = self._find_monitor()
        orch = self._process_values(self.orch_pid, logical)
        monitor = self._process_values(monitor_pid, logical)

        def io_rate(values: list[Any]) -> tuple[float, float]:
            pid = values[0]
            if pid is None:
                return 0.0, 0.0
            current = (int(values[4]), int(values[5]))
            previous = self._last_io.get(pid, current)
            self._last_io[pid] = current
            return (
                max(0, current[0] - previous[0]) / (1024 * 1024) / elapsed,
                max(0, current[1] - previous[1]) / (1024 * 1024) / elapsed,
            )

        orch_read, orch_write = io_rate(orch)
        monitor_read, monitor_write = io_rate(monitor)
        disk_read = disk.read_bytes if disk else 0
        disk_write = disk.write_bytes if disk else 0
        if self._last_disk is None:
            disk_read_rate = disk_write_rate = 0.0
        else:
            disk_read_rate = (
                max(0, disk_read - self._last_disk[0]) / (1024 * 1024) / elapsed
            )
            disk_write_rate = (
                max(0, disk_write - self._last_disk[1]) / (1024 * 1024) / elapsed
            )
        self._last_disk = (disk_read, disk_write)
        trace_size = 0
        if self.traces_path is not None:
            with contextlib.suppress(OSError):
                trace_size = self.traces_path.stat().st_size
        writer.writerow(
            {
                "timestamp_utc": _utc_now(),
                "timestamp_local": datetime.now().astimezone().isoformat(),
                "elapsed_s": round(time.monotonic() - self._started, 3),
                "sys_cpu_pct": psutil.cpu_percent(interval=None),
                "sys_ram_used_mb": virtual.used / (1024 * 1024),
                "sys_ram_pct": virtual.percent,
                "sys_disk_read_mb_s": disk_read_rate,
                "sys_disk_write_mb_s": disk_write_rate,
                "orch_pid": orch[0],
                "orch_cpu_pct_raw": orch[1],
                "orch_cpu_pct_norm": orch[2],
                "orch_ram_rss_mb": orch[3],
                "orch_io_read_mb_s": orch_read,
                "orch_io_write_mb_s": orch_write,
                "mon_pid": monitor[0],
                "mon_cpu_pct_raw": monitor[1],
                "mon_cpu_pct_norm": monitor[2],
                "mon_ram_rss_mb": monitor[3],
                "mon_io_read_mb_s": monitor_read,
                "mon_io_write_mb_s": monitor_write,
                "traces_size_bytes": trace_size,
            }
        )

    def _run(self) -> None:
        self._started = time.monotonic()
        self.csv_path.parent.mkdir(parents=True, exist_ok=True)
        with self.csv_path.open("w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=CSV_COLUMNS)
            writer.writeheader()
            psutil.cpu_percent(interval=None)
            if self.orch_pid is not None:
                with contextlib.suppress(
                    psutil.NoSuchProcess, psutil.AccessDenied, OSError
                ):
                    self._get_cached_process(self.orch_pid)
            mon_pid = self._find_monitor()
            if mon_pid is not None:
                with contextlib.suppress(
                    psutil.NoSuchProcess, psutil.AccessDenied, OSError
                ):
                    self._get_cached_process(mon_pid)
            while not self._stop.is_set():
                self._sample(writer)
                file.flush()
                self._stop.wait(self.interval_s)

    def start(self) -> None:
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run, name="ResourceProfiler", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=max(2.0, self.interval_s * 4))

    def __enter__(self) -> ResourceProfiler:
        self.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.stop()
