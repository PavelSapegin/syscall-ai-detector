"""Deterministic offline workload for baseline and overhead measurements."""

from __future__ import annotations

import contextlib
import hashlib
import importlib
import os
import shutil
import subprocess
import sys
import time
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

try:
    winreg: Any = importlib.import_module("winreg")
except ImportError:  # pragma: no cover - non-Windows
    winreg = None


def _utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class MacroWorkload:
    """Runs repeatable FileIO, process, and optional Windows registry activity."""

    def __init__(self) -> None:
        self._archive: Path | None = None

    def setup(self, sandbox_dir: Path, fast: bool = False) -> Path:
        """Create a local archive containing deterministic small files."""
        run_dir = sandbox_dir / "workload_run"
        run_dir.mkdir(parents=True, exist_ok=True)
        self._archive = run_dir / "payload.zip"
        count = 120 if fast else 1500
        size = 2048 if fast else 3072
        with zipfile.ZipFile(
            self._archive, "w", compression=zipfile.ZIP_STORED
        ) as archive:
            data = (b"syscall-benchmark-data-" * 256)[:size]
            for index in range(count):
                name = f"source/file_{index:05d}.dat"
                archive.writestr(name, data + str(index).encode())
        return run_dir

    def _registry_block(self, fast: bool) -> int:
        if os.name != "nt" or winreg is None:
            return 0
        count = 30 if fast else 250
        key_path = r"Software\SyscallBench_Workload"
        operations = 0
        try:
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key_path) as key:
                for index in range(count):
                    name = f"SyscallBench_{index:04d}"
                    winreg.SetValueEx(key, name, 0, winreg.REG_SZ, "benchmark")
                    winreg.QueryValueEx(key, name)
                    operations += 2
                    winreg.DeleteValue(key, name)
                    operations += 1
        finally:
            with contextlib.suppress(OSError):
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key_path)
        return operations

    def run(self, sandbox_dir: Path, fast: bool = False) -> dict[str, Any]:
        """Execute one workload run and return raw measurements."""
        started = time.perf_counter()
        start_utc = _utc_now()
        run_dir = self.setup(sandbox_dir, fast=fast)
        extract_dir = run_dir / "extracted"
        archive_path = self._archive
        if archive_path is None:
            raise RuntimeError("Workload archive was not created")
        with zipfile.ZipFile(archive_path) as archive:
            archive.extractall(extract_dir)

        files = list((extract_dir / "source").iterdir())
        digest = hashlib.sha256()
        for path in files:
            digest.update(path.read_bytes())

        copy_dir = run_dir / "copied"
        copy_dir.mkdir()
        for path in files[::10]:
            shutil.copy2(path, copy_dir / path.name)

        count = 8 if fast else 40
        for _ in range(count):
            command = (
                ["cmd.exe", "/c", "echo", "ok"]
                if os.name == "nt"
                else [sys.executable, "-c", "pass"]
            )
            subprocess.run(command, check=True, stdout=subprocess.DEVNULL)  # noqa: S603

        registry_ops = self._registry_block(fast)
        _ = digest.digest()
        end_utc = _utc_now()
        result = {
            "duration_sec": time.perf_counter() - started,
            "files_processed": len(files),
            "subprocesses_spawned": count,
            "registry_ops": registry_ops,
            "t_start_utc": start_utc,
            "t_end_utc": end_utc,
        }
        self.cleanup(sandbox_dir)
        return result

    def cleanup(self, sandbox_dir: Path) -> None:
        """Remove all workload artifacts and the temporary registry key."""
        run_dir = sandbox_dir / "workload_run"
        if run_dir.exists():
            shutil.rmtree(run_dir, ignore_errors=True)
        if os.name == "nt" and winreg is not None:
            with contextlib.suppress(OSError):
                winreg.DeleteKey(
                    winreg.HKEY_CURRENT_USER, r"Software\SyscallBench_Workload"
                )
