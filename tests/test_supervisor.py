"""Unit tests for MonitorSupervisor."""

from __future__ import annotations

import sys
import time

from src.orchestrator.supervisor import MonitorSupervisor


def test_start_and_stop_lifecycle() -> None:
    """Test starting and gracefully stopping a supervised process."""
    cmd = f'"{sys.executable}" -c "import time; time.sleep(10)"'
    supervisor = MonitorSupervisor(command=cmd, restart_cooldown_s=0.2)

    success = supervisor.start()
    assert success is True
    assert supervisor.is_alive
    assert supervisor.process is not None

    supervisor.stop(timeout_s=2.0)
    assert not supervisor.is_alive
    assert supervisor.process is None


def test_invalid_command_handled() -> None:
    """Test that bad command fails safely without uncaught exceptions."""
    supervisor = MonitorSupervisor(command="non_existent_executable_12345")
    success = supervisor.start()
    assert success is False
    assert not supervisor.is_alive


def test_watchdog_auto_restart() -> None:
    """Test watchdog auto-restarts process after unexpected death."""
    cmd = f'"{sys.executable}" -c "import time; time.sleep(10)"'
    supervisor = MonitorSupervisor(command=cmd, restart_cooldown_s=0.2)

    supervisor.start()
    assert supervisor.is_alive
    initial_proc = supervisor.process
    assert initial_proc is not None

    # Simulate unexpected crash by directly killing the subprocess
    initial_proc.kill()
    initial_proc.wait(timeout=1.0)

    # Allow watchdog to detect and restart (interval is 1.0s + cooldown 0.2s)
    time.sleep(2.0)

    assert supervisor.restart_count >= 1
    assert supervisor.is_alive
    assert supervisor.process is not None
    assert supervisor.process.pid != initial_proc.pid

    supervisor.stop()


def test_supervisor_pipe_flags_and_exclude_pid() -> None:
    """Pipe mode adds --stdout and --exclude-pid while stripping --output."""
    cmd = f'"{sys.executable}" -u helper.py --output=old.jsonl --output old2.jsonl'
    supervisor = MonitorSupervisor(
        command=cmd,
        use_stdout_pipe=True,
        exclude_pids={1234, 5678},
    )
    resolved = supervisor._resolve_default_command()
    assert "--stdout" in resolved
    assert "--exclude-pid=1234" in resolved
    assert "--exclude-pid=5678" in resolved
    assert "--output" not in resolved
    assert "old2.jsonl" not in resolved
    assert not any(a.startswith("--output=") for a in resolved)


def test_supervisor_drains_stderr_and_reconnects_generations() -> None:
    """Stderr drain prevents deadlock and wait_for_stdout advances generations."""
    script = (
        "import json, sys, time; "
        "sys.stderr.write(('WARN line\\n') * 300); sys.stderr.flush(); "
        "sys.stdout.write(json.dumps(dict(ok=1)) + chr(10)); sys.stdout.flush(); "
        "time.sleep(0.3)"
    )
    cmd = f'"{sys.executable}" -c "{script}"'
    supervisor = MonitorSupervisor(
        command=cmd,
        restart_cooldown_s=0.1,
        use_stdout_pipe=False,
    )
    try:
        assert supervisor.start() is True
        gen1, stream1 = supervisor.wait_for_stdout(0, timeout_s=2.0)
        assert gen1 == 1
        assert stream1 is not None
        line1 = stream1.readline()
        assert b'"ok": 1' in line1

        # Wait for subprocess to exit and watchdog to spawn generation 2
        gen2, stream2 = supervisor.wait_for_stdout(gen1, timeout_s=3.5)
        assert gen2 >= 2
        assert stream2 is not None
        line2 = stream2.readline()
        assert b'"ok": 1' in line2
    finally:
        supervisor.stop(timeout_s=2.0)
