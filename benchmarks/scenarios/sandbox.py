from __future__ import annotations

import contextlib
import http.server
import json
import mmap
import os
import shutil
import tempfile
import threading
import time
from functools import partial
from pathlib import Path
from typing import Any

from benchmarks.scenarios.models import MetricValue

psutil: Any = None
try:
    import psutil as _psutil

    psutil = _psutil
except ImportError:  # pragma: no cover - only affects incomplete environments
    pass

winreg: Any
try:
    import winreg as _winreg

    winreg = _winreg
except ImportError:
    winreg = None


class SandboxViolation(ValueError):
    """Raised when a path escapes the configured sandbox."""


def default_sandbox_root(purpose: str = "temp", scenario_id: str | None = None) -> Path:
    """Return an isolated default sandbox root aligned with feature path rules."""
    if os.name == "nt":
        if purpose == "userdocs":
            base = Path.home() / "Documents" / "SyscallBench_Ransomware"
        else:
            base = Path(tempfile.gettempdir()) / "SyscallBench"
    else:
        folder = "SyscallBench_Ransomware" if purpose == "userdocs" else "SyscallBench"
        base = Path(tempfile.gettempdir()) / folder
    return base / scenario_id if scenario_id else base


def _is_safe_to_remove(path: Path) -> bool:
    """Ensure rmtree never targets user home, Documents, Temp root, or drive root."""
    resolved = path.resolve()
    if len(resolved.parts) < 2:
        return False
    protected = {
        Path.home().resolve(),
        (Path.home() / "Documents").resolve(),
        Path(tempfile.gettempdir()).resolve(),
    }
    return resolved not in protected


class ProgressChannel:
    """Windows named-mmap JSON progress channel (no-op on POSIX)."""

    BUFFER_SIZE = 4096

    def __init__(
        self,
        name: str | None = None,
        create: bool = False,
        size: int = BUFFER_SIZE,
    ) -> None:
        self._size = size
        self._data: dict[str, MetricValue] = {}
        self._mmap: mmap.mmap | None = None

        if create:
            self.name = (
                name
                or f"Local\\SyscallBenchProgress_{os.getpid()}_{time.monotonic_ns()}"
            )
        else:
            if not name:
                raise ValueError("ProgressChannel name is required when create=False")
            self.name = name

        if os.name == "nt":
            self._mmap = mmap.mmap(
                -1,
                self._size,
                tagname=self.name,  # type: ignore[call-arg]
            )
            if create:
                self._mmap.seek(0)
                self._mmap.write(b"\x00" * self._size)

    def update(self, key: str, value: MetricValue) -> None:
        if self._mmap is None:
            return
        self._data[key] = value
        raw = json.dumps(self._data).encode("utf-8") + b"\x00"
        if len(raw) > self._size:
            raise ValueError(f"Progress payload exceeds {self._size} bytes")
        self._mmap.seek(0)
        self._mmap.write(raw)

    def read(self) -> dict[str, MetricValue]:
        if self._mmap is None:
            return {}
        self._mmap.seek(0)
        raw = self._mmap.read(self._size).split(b"\x00", 1)[0]
        if not raw:
            return {}
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            return {}
        return parsed if isinstance(parsed, dict) else {}

    def close(self, unlink: bool = False) -> None:
        _ = unlink
        if self._mmap is not None:
            with contextlib.suppress(OSError):
                self._mmap.close()
            self._mmap = None


class SandboxManager:
    """Owns filesystem, registry, HTTP, and process cleanup for a scenario."""

    REGISTRY_PREFIX = "SyscallBench_"
    RUN_KEY_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
    DEFENDER_POLICY_HKCU_PATH = r"Software\Policies\Microsoft\Windows Defender"

    def __init__(
        self,
        sandbox_dir: Path | None = None,
        dry_run: bool = False,
        progress_shm_name: str | None = None,
    ) -> None:
        self.root = (sandbox_dir or default_sandbox_root("temp")).expanduser()
        self.dry_run = dry_run
        self.tracked_pids: set[int] = set()
        self._server: http.server.ThreadingHTTPServer | None = None
        self._server_thread: threading.Thread | None = None
        self._registry_values: set[str] = set()
        self._progress: ProgressChannel | None = (
            ProgressChannel(name=progress_shm_name, create=False)
            if progress_shm_name
            else None
        )

    def prepare(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        if not self.dry_run and not self._server:
            handler = partial(
                http.server.SimpleHTTPRequestHandler, directory=str(self.root)
            )
            self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
            self._server_thread = threading.Thread(
                target=self._server.serve_forever,
                name="syscall-bench-http",
                daemon=True,
            )
            self._server_thread.start()

    @property
    def local_http_url(self) -> str:
        if self._server is None:
            return "http://127.0.0.1:0"
        return f"http://127.0.0.1:{self._server.server_port}"

    def path(self, *parts: str) -> Path:
        candidate = self.root.joinpath(*parts).resolve()
        try:
            candidate.relative_to(self.root.resolve())
        except ValueError as exc:
            raise SandboxViolation(f"Path escapes sandbox: {candidate}") from exc
        return candidate

    def write_bytes(self, relative_path: str, data: bytes) -> Path:
        target = self.path(relative_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        return target

    def write_text(self, relative_path: str, data: str) -> Path:
        target = self.path(relative_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(data, encoding="utf-8")
        return target

    def register_pid(self, pid: int) -> None:
        self.tracked_pids.add(pid)

    def record_progress(self, key: str, value: MetricValue) -> None:
        if self._progress is not None:
            self._progress.update(key, value)

    def close_progress(self) -> None:
        if self._progress is not None:
            self._progress.close(unlink=False)
            self._progress = None

    def register_run_value(self, suffix: str, value_data: str) -> bool:
        value_name = f"{self.REGISTRY_PREFIX}{suffix}"
        self._registry_values.add(value_name)
        if self.dry_run or winreg is None or os.name != "nt":
            return True
        try:
            with winreg.CreateKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Run",
            ) as key:
                winreg.SetValueEx(key, value_name, 0, winreg.REG_SZ, value_data)
            return True
        except OSError:
            return False

    def has_run_value(self, suffix: str) -> bool:
        value_name = f"{self.REGISTRY_PREFIX}{suffix}"
        if self.dry_run or winreg is None or os.name != "nt":
            return False
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                self.RUN_KEY_PATH,
                0,
                winreg.KEY_READ,
            ) as key:
                winreg.QueryValueEx(key, value_name)
                return True
        except OSError:
            return False

    def tamper_defender_policy_hkcu(self, suffix: str, value_data: str = "1") -> bool:
        """Safely write a SyscallBench_* value in HKCU Defender policy key."""
        value_name = f"{self.REGISTRY_PREFIX}{suffix}"
        self._registry_values.add(value_name)
        if self.dry_run or winreg is None or os.name != "nt":
            return True
        try:
            with winreg.CreateKey(
                winreg.HKEY_CURRENT_USER,
                self.DEFENDER_POLICY_HKCU_PATH,
            ) as key:
                winreg.SetValueEx(key, value_name, 0, winreg.REG_SZ, value_data)
            return True
        except OSError:
            return False

    def read_defender_policy(self) -> bool:
        if self.dry_run or winreg is None or os.name != "nt":
            return True
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Policies\Microsoft\Windows Defender",
                0,
                winreg.KEY_READ,
            ):
                return True
        except OSError:
            return False

    def process_tree(self) -> set[int]:
        if psutil is None:
            return set(self.tracked_pids)
        pids: set[int] = set()
        for pid in list(self.tracked_pids):
            try:
                process = psutil.Process(pid)
                if process.status() == psutil.STATUS_ZOMBIE:
                    continue
                pids.add(pid)
                for child in process.children(recursive=True):
                    with contextlib.suppress(psutil.NoSuchProcess, psutil.AccessDenied):
                        if child.status() != psutil.STATUS_ZOMBIE:
                            pids.add(child.pid)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return pids

    def _cleanup_registry(self) -> None:
        if winreg is None or os.name != "nt":
            return
        for key_path in (self.RUN_KEY_PATH, self.DEFENDER_POLICY_HKCU_PATH):
            with (
                contextlib.suppress(OSError),
                winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER,
                    key_path,
                    0,
                    winreg.KEY_ALL_ACCESS,
                ) as key,
            ):
                for index in range(winreg.QueryInfoKey(key)[1] - 1, -1, -1):
                    name, _, _ = winreg.EnumValue(key, index)
                    if name.startswith(self.REGISTRY_PREFIX):
                        with contextlib.suppress(OSError):
                            winreg.DeleteValue(key, name)
        with contextlib.suppress(OSError):
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, self.DEFENDER_POLICY_HKCU_PATH)

    def cleanup(self) -> None:
        if psutil is not None:
            pids = self.process_tree()
            for process in psutil.process_iter(["pid", "cwd"]):
                try:
                    cwd = process.info.get("cwd")
                    if cwd and Path(cwd).resolve().is_relative_to(self.root.resolve()):
                        pids.add(process.pid)
                except (OSError, psutil.Error):
                    continue
            for pid in pids:
                with contextlib.suppress(psutil.NoSuchProcess, psutil.AccessDenied):
                    psutil.Process(pid).kill()
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        self._cleanup_registry()
        self.close_progress()
        if self.root.exists() and _is_safe_to_remove(self.root):
            shutil.rmtree(self.root, ignore_errors=True)
        self.tracked_pids.clear()
