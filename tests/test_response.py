"""Unit tests for ResponseEngine."""

from __future__ import annotations

import subprocess
import sys
import time
from collections.abc import Callable

from src.orchestrator.response import ResponseEngine


def test_kill_single_process(
    process_spawner: Callable[..., subprocess.Popen],
) -> None:
    """Test terminating an active target process."""
    proc = process_spawner("import time; time.sleep(30)")
    pid = proc.pid

    results = ResponseEngine.terminate_process_tree(pid)
    assert pid in results["killed"] or pid in results["already_dead"]
    proc.wait(timeout=2.0)
    assert proc.poll() is not None


def test_kill_process_tree(
    process_spawner: Callable[..., subprocess.Popen],
) -> None:
    """Test recursive termination of parent and spawned child."""
    py_exe = sys.executable
    parent_script = (
        "import subprocess, sys, time\n"
        f"child = subprocess.Popen(['{py_exe}', '-c', 'import time; time.sleep(30)'])\n"
        "time.sleep(30)\n"
    )
    parent = process_spawner(parent_script)
    parent_pid = parent.pid

    # Allow child time to spawn
    time.sleep(0.5)

    results = ResponseEngine.terminate_process_tree(parent_pid)
    assert parent_pid in results["killed"] or parent_pid in results["already_dead"]
    parent.wait(timeout=2.0)
    assert parent.poll() is not None


def test_already_dead_pid() -> None:
    """Test terminating a non-existent PID handles cleanly without failure."""
    dead_pid = 999999
    results = ResponseEngine.terminate_process_tree(dead_pid)
    assert dead_pid in results["already_dead"]
    assert len(results["failed"]) == 0


def test_explicit_descendants_kill(
    process_spawner: Callable[..., subprocess.Popen],
) -> None:
    """Test passing explicit descendant PIDs to terminate_process_tree."""
    proc1 = process_spawner("import time; time.sleep(30)")
    proc2 = process_spawner("import time; time.sleep(30)")

    results = ResponseEngine.terminate_process_tree(
        root_pid=proc1.pid,
        known_descendant_pids={proc2.pid},
    )

    all_terminated = set(results["killed"]) | set(results["already_dead"])
    assert proc1.pid in all_terminated
    assert proc2.pid in all_terminated


def test_taskkill_marks_terminated_pids_as_killed(monkeypatch: object) -> None:
    """PIDs alive before taskkill and dead after must be recorded in killed."""
    import pytest

    assert isinstance(monkeypatch, pytest.MonkeyPatch)
    alive = {101: True, 102: True, 103: False}

    class _FakeProc:
        def __init__(self, pid: int) -> None:
            self.pid = pid

        def children(self, recursive: bool = True) -> list[_FakeProc]:
            return [_FakeProc(102)] if self.pid == 101 else []

    class _FakeRunResult:
        returncode = 0
        stdout = "SUCCESS"
        stderr = ""

    def _fake_run(*args: object, **kwargs: object) -> _FakeRunResult:
        alive[101] = False
        alive[102] = False
        return _FakeRunResult()

    monkeypatch.setattr("src.orchestrator.response.sys.platform", "win32")
    monkeypatch.setattr("src.orchestrator.response.psutil.Process", _FakeProc)
    monkeypatch.setattr(
        "src.orchestrator.response.psutil.pid_exists", lambda pid: alive.get(pid, False)
    )
    monkeypatch.setattr("src.orchestrator.response.subprocess.run", _fake_run)

    results = ResponseEngine.terminate_process_tree(101, known_descendant_pids={103})
    assert sorted(results["killed"]) == [101, 102]
    assert results["already_dead"] == [103]
    assert results["failed"] == []
