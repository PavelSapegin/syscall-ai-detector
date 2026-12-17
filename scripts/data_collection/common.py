"""Shared utilities for clean malware and valid ETW trace collection."""

from __future__ import annotations

import contextlib
import ctypes
import http.server
import json
import logging
import os
import shutil
import subprocess
import threading
import time
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger("data_collection")


def is_admin() -> bool:
    """Return True if the current process has Administrator/root privileges."""
    if os.name == "nt":
        try:
            shell32 = getattr(ctypes, "windll", None)
            if shell32 is None:
                return False
            return bool(shell32.shell32.IsUserAnAdmin())
        except Exception:
            return False
    geteuid = getattr(os, "geteuid", None)
    return bool(geteuid is not None and geteuid() == 0)


def resolve_monitor_exe(explicit_path: Path | None = None) -> Path:
    """Locate SyscallMonitor.exe using explicit path or standard build locations."""
    if explicit_path is not None:
        if explicit_path.exists():
            return explicit_path.resolve()
        raise FileNotFoundError(f"SyscallMonitor not found at {explicit_path}")

    candidates = (
        Path("SyscallMonitor/bin/Release/net6.0/win-x64/publish/SyscallMonitor.exe"),
        Path("SyscallMonitor/bin/Release/net8.0/SyscallMonitor.exe"),
        Path("SyscallMonitor/bin/Release/net6.0/SyscallMonitor.exe"),
        Path("SyscallMonitor/bin/Debug/net8.0/SyscallMonitor.exe"),
        Path("SyscallMonitor/bin/Debug/net6.0/SyscallMonitor.exe"),
    )
    for candidate in candidates:
        if candidate.exists():
            return candidate.resolve()
    raise FileNotFoundError(
        "SyscallMonitor.exe not found in standard build directories. "
        "Pass --monitor-exe explicitly."
    )


def parse_ts(ts: str | None) -> datetime:
    """Parse ETW JSONL timestamp string into datetime."""
    if not ts:
        raise ValueError("Empty timestamp")
    try:
        return datetime.strptime(ts, "%Y-%m-%d %H:%M:%S.%f")
    except ValueError:
        normalized = ts[:-1] + "+00:00" if ts.endswith("Z") else ts
        return datetime.fromisoformat(normalized)


def start_monitor(
    monitor_exe: Path, raw_trace_path: Path, warmup_s: float = 2.0
) -> subprocess.Popen[bytes]:
    """Start SyscallMonitor.exe system-wide (no --pid/--process-name) and wait."""
    raw_trace_path.parent.mkdir(parents=True, exist_ok=True)
    raw_trace_path.unlink(missing_ok=True)
    cmd = [str(monitor_exe), f"--output={raw_trace_path}"]
    proc = subprocess.Popen(  # noqa: S603
        cmd,
        cwd=str(monitor_exe.parent),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(warmup_s)
    return proc


def stop_monitor_gracefully(
    proc: subprocess.Popen[bytes],
    raw_trace_path: Path | None = None,
    monitor_exe: Path | None = None,
) -> None:
    """Gracefully stop SyscallMonitor (taskkill without /F -> wait -> kill)."""
    if proc.poll() is None:
        if os.name == "nt":
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                subprocess.run(  # noqa: S603
                    ["taskkill", "/PID", str(proc.pid)],  # noqa: S607
                    check=False,
                    capture_output=True,
                    timeout=5.0,
                )
        else:
            proc.terminate()
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=3.0)

    if raw_trace_path is not None and (
        not raw_trace_path.exists() or raw_trace_path.stat().st_size == 0
    ):
        fallbacks: list[Path] = [Path.cwd() / "traces.jsonl"]
        if monitor_exe is not None:
            fallbacks.insert(0, monitor_exe.parent / "traces.jsonl")
        for fb in fallbacks:
            if fb.exists() and fb.stat().st_size > 0:
                raw_trace_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(fb), str(raw_trace_path))
                break


def filter_trace_by_process_tree(
    raw_path: Path, out_path: Path, root_pid: int
) -> dict[str, Any]:
    """Two-pass BFS over ProcessStart to isolate root_pid's process tree."""
    children_map: dict[int, set[int]] = defaultdict(set)
    with raw_path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            text = line.strip()
            if not text:
                continue
            try:
                ev = json.loads(text)
            except json.JSONDecodeError:
                continue
            if ev.get("EventType") == "ProcessStart":
                pid = ev.get("ProcessID")
                ppid = ev.get("ParentProcessID")
                if isinstance(pid, int) and isinstance(ppid, int):
                    children_map[ppid].add(pid)

    family_pids: set[int] = {root_pid}
    queue: deque[int] = deque([root_pid])
    while queue:
        cur = queue.popleft()
        for child in children_map.get(cur, ()):
            if child not in family_pids:
                family_pids.add(child)
                queue.append(child)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    kept = 0
    has_root_ps = False
    timestamps: list[float] = []

    with (
        raw_path.open("r", encoding="utf-8", errors="replace") as fin,
        out_path.open("w", encoding="utf-8") as fout,
    ):
        for line in fin:
            text = line.strip()
            if not text:
                continue
            try:
                ev = json.loads(text)
            except json.JSONDecodeError:
                continue
            pid = ev.get("ProcessID")
            if pid in family_pids:
                fout.write(json.dumps(ev, ensure_ascii=False) + "\n")
                kept += 1
                if pid == root_pid and ev.get("EventType") == "ProcessStart":
                    has_root_ps = True
                with contextlib.suppress(ValueError, TypeError):
                    timestamps.append(parse_ts(ev.get("Timestamp")).timestamp())

    lifetime_s = (max(timestamps) - min(timestamps)) if len(timestamps) >= 2 else 0.0
    return {
        "family_pids": sorted(family_pids),
        "total_events": kept,
        "has_root_process_start": has_root_ps,
        "lifetime_s": round(lifetime_s, 3),
    }


def validate_malware_trace(
    path: Path, root_pid: int | None = None, min_events: int = 40
) -> dict[str, Any]:
    """Validate that a malware trace has ProcessStart, >= min_events, and lifetime."""
    if not path.exists():
        return {
            "valid": False,
            "reason": "file_missing",
            "total_events": 0,
            "has_process_start": False,
            "lifetime_s": 0.0,
        }

    total = 0
    has_ps = False
    timestamps: list[float] = []
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            text = line.strip()
            if not text:
                continue
            try:
                ev = json.loads(text)
            except json.JSONDecodeError:
                continue
            total += 1
            if ev.get("EventType") == "ProcessStart" and (
                root_pid is None or ev.get("ProcessID") == root_pid
            ):
                has_ps = True
            with contextlib.suppress(ValueError, TypeError):
                timestamps.append(parse_ts(ev.get("Timestamp")).timestamp())

    lifetime_s = (max(timestamps) - min(timestamps)) if len(timestamps) >= 2 else 0.0
    reasons: list[str] = []
    if not has_ps:
        reasons.append("missing_process_start")
    if total < min_events:
        reasons.append(f"too_few_events({total}<{min_events})")
    return {
        "valid": len(reasons) == 0,
        "reason": ";".join(reasons) if reasons else "OK",
        "total_events": total,
        "has_process_start": has_ps,
        "lifetime_s": round(lifetime_s, 3),
    }


def validate_valid_trace(
    path: Path, min_long_roots: int = 1, min_lifetime_s: float = 30.0
) -> dict[str, Any]:
    """Validate that a valid trace has >= min_long_roots living >= min_lifetime_s."""
    if not path.exists():
        return {
            "valid": False,
            "reason": "file_missing",
            "long_roots": 0,
            "total_roots": 0,
            "total_events": 0,
        }

    total_events = 0
    procstarts: list[tuple[int, int | None, float]] = []
    ps_pids: set[int] = set()
    stop_times: dict[int, float] = {}
    max_ts: float | None = None

    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            text = line.strip()
            if not text:
                continue
            try:
                ev = json.loads(text)
            except json.JSONDecodeError:
                continue
            total_events += 1
            try:
                ts = parse_ts(ev.get("Timestamp")).timestamp()
            except (ValueError, TypeError):
                continue
            if max_ts is None or ts > max_ts:
                max_ts = ts

            et = ev.get("EventType")
            pid = ev.get("ProcessID")
            if not isinstance(pid, int):
                continue
            if et == "ProcessStart":
                ppid = ev.get("ParentProcessID")
                ppid_int = ppid if isinstance(ppid, int) else None
                procstarts.append((pid, ppid_int, ts))
                ps_pids.add(pid)
            elif et == "ProcessStop" and (
                pid not in stop_times or ts < stop_times[pid]
            ):
                stop_times[pid] = ts

    roots = [(pid, ts) for pid, ppid, ts in procstarts if ppid not in ps_pids]
    long_roots = 0
    for pid, start_ts in roots:
        end_ts = stop_times.get(pid, max_ts if max_ts is not None else start_ts)
        if (end_ts - start_ts) >= min_lifetime_s:
            long_roots += 1

    valid = long_roots >= min_long_roots
    return {
        "valid": valid,
        "reason": "OK" if valid else f"long_roots({long_roots}<{min_long_roots})",
        "long_roots": long_roots,
        "total_roots": len(roots),
        "total_events": total_events,
    }


class LocalHttpServer:
    """Offline loopback HTTP server supporting GET payloads and POST exfil."""

    def __init__(self, payload: bytes = b"echo safe local payload\r\n") -> None:
        self.payload = payload
        self.received_posts: list[bytes] = []
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        if self._server is None:
            return "http://127.0.0.1:0"
        return f"http://127.0.0.1:{self._server.server_port}"

    def __enter__(self) -> LocalHttpServer:
        parent = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(parent.payload)))
                self.end_headers()
                self.wfile.write(parent.payload)

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or 0)
                body = self.rfile.read(length) if length > 0 else b""
                parent.received_posts.append(body)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"OK")

            def log_message(self, format: str, *args: object) -> None:
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="data-collection-http",
            daemon=True,
        )
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None


class ManifestStore:
    """Persistent JSON manifest for resumable data collection."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.entries: dict[str, dict[str, Any]] = {}
        if path.exists():
            try:
                loaded = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    self.entries = loaded
            except (OSError, json.JSONDecodeError):
                self.entries = {}

    def is_completed(self, name: str) -> bool:
        entry = self.entries.get(name)
        return isinstance(entry, dict) and entry.get("status") == "OK"

    def record(self, name: str, data: dict[str, Any]) -> None:
        self.entries[name] = data
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(
            json.dumps(self.entries, indent=2, ensure_ascii=False), encoding="utf-8"
        )


def safe_rmtree(
    path: Path, required_prefixes: tuple[str, ...] = ("TrainSim_", "ValidTrain_")
) -> None:
    """Safely remove a temporary directory only if its name starts with a prefix."""
    resolved = path.resolve()
    if len(resolved.parts) < 2:
        raise ValueError(f"Refusing to remove root/shallow path: {resolved}")
    if not any(part.startswith(required_prefixes) for part in resolved.parts):
        raise ValueError(
            f"Refusing to remove path without {required_prefixes} prefix: {resolved}"
        )
    if resolved.exists():
        shutil.rmtree(resolved, ignore_errors=True)
