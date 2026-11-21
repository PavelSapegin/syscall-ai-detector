from __future__ import annotations

import contextlib
import http.server
import os
import shutil
import tempfile
import threading
from functools import partial
from pathlib import Path
from typing import Any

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


class SandboxManager:
    """Owns filesystem, registry, HTTP, and process cleanup for a scenario."""

    REGISTRY_PREFIX = "SyscallBench_"

    def __init__(self, sandbox_dir: Path | None = None, dry_run: bool = False) -> None:
        default = (
            Path(r"C:\BenchSandbox")
            if os.name == "nt"
            else Path(tempfile.gettempdir()) / "bench_sandbox"
        )
        self.root = (sandbox_dir or default).expanduser()
        self.dry_run = dry_run
        self.tracked_pids: set[int] = set()
        self._server: http.server.ThreadingHTTPServer | None = None
        self._server_thread: threading.Thread | None = None
        self._registry_values: set[str] = set()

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
                pids.add(pid)
                pids.update(child.pid for child in process.children(recursive=True))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return pids

    def _cleanup_registry(self) -> None:
        if winreg is None or os.name != "nt":
            return
        with (
            contextlib.suppress(OSError),
            winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                0,
                winreg.KEY_ALL_ACCESS,
            ) as key,
        ):
            for index in range(winreg.QueryInfoKey(key)[1] - 1, -1, -1):
                name, _, _ = winreg.EnumValue(key, index)
                if name.startswith(self.REGISTRY_PREFIX):
                    with contextlib.suppress(OSError):
                        winreg.DeleteValue(key, name)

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
        if self.root.exists():
            shutil.rmtree(self.root, ignore_errors=True)
        self.tracked_pids.clear()
