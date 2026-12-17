"""Unit tests for EventIngestionWorker."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest
from src.orchestrator.ingestion import EventIngestionWorker
from src.orchestrator.registry import ProcessRegistry, ProcessStatus


def test_ingestion_routing(tmp_path: Path) -> None:
    """Test streaming ingestion and routing of event types into ProcessRegistry."""
    traces_path = tmp_path / "traces.jsonl"
    registry = ProcessRegistry()

    worker = EventIngestionWorker(
        traces_path=traces_path,
        registry=registry,
        read_from_beginning=True,
        poll_interval_s=0.02,
    )

    worker.start()
    time.sleep(0.1)

    events = [
        {
            "Timestamp": "2026-10-22 10:00:00.000",
            "EventType": "ProcessStart",
            "ProcessID": 5001,
            "ParentProcessID": 1000,
            "ImageFileName": "service.exe",
        },
        {
            "Timestamp": "2026-10-22 10:00:01.000",
            "EventType": "FileIOCreate",
            "ProcessID": 5001,
            "FileName": "C:\\config.ini",
        },
        {
            "Timestamp": "2026-10-22 10:00:02.000",
            "EventType": "ProcessStop",
            "ProcessID": 5001,
            "ExitCode": 0,
        },
    ]

    with open(traces_path, "w", encoding="utf-8") as f:
        for ev in events:
            f.write(json.dumps(ev) + "\n")
            f.flush()

    time.sleep(0.3)
    worker.stop()

    assert worker.events_processed == 3
    proc = registry.get(5001)
    assert proc is not None
    assert proc.image_file_name == "service.exe"
    assert proc.status == ProcessStatus.STOPPED
    assert proc.events_closed is True
    assert len(proc.events) == 0


def test_corrupted_json_and_incomplete_lines(tmp_path: Path) -> None:
    """Test handling of invalid JSON syntax and lines split across flush operations."""
    traces_path = tmp_path / "traces.jsonl"
    registry = ProcessRegistry()

    worker = EventIngestionWorker(
        traces_path=traces_path,
        registry=registry,
        read_from_beginning=True,
        poll_interval_s=0.02,
    )

    with open(traces_path, "w", encoding="utf-8") as f:
        # 1. Invalid JSON line
        f.write("CORRUPTED JSON LINE\n")
        f.flush()

    worker.start()
    time.sleep(0.1)

    # 2. Incomplete line chunk followed by remainder
    with open(traces_path, "a", encoding="utf-8") as f:
        f.write('{"Timestamp": "2026-10-22 10:00:00.000", "EventType": "FileIOWrite", ')
        f.flush()
        time.sleep(0.05)
        f.write('"ProcessID": 8000}\n')
        f.flush()

    time.sleep(0.3)
    worker.stop()

    assert worker.parse_errors >= 1
    assert worker.events_processed == 1
    assert registry.get(8000) is not None


def test_file_rotation(tmp_path: Path) -> None:
    """Test worker detects file rotation/truncation and continues reading."""
    traces_path = tmp_path / "traces.jsonl"
    registry = ProcessRegistry()

    # Create initial file with multiple events so file offset is large
    events = [
        {
            "Timestamp": "2026-10-22 10:00:00.000",
            "EventType": "ProcessStart",
            "ProcessID": 7001 + i,
            "ParentProcessID": 1,
            "ImageFileName": f"proc{i}.exe",
        }
        for i in range(5)
    ]
    traces_path.write_text(
        "".join(json.dumps(e) + "\n" for e in events), encoding="utf-8"
    )

    worker = EventIngestionWorker(
        traces_path=traces_path,
        registry=registry,
        read_from_beginning=True,
        poll_interval_s=0.02,
    )
    worker.start()
    time.sleep(0.2)

    assert registry.get(7001) is not None

    # Simulate rotation/truncation: rewrite file with smaller size and new event.
    # On Windows, deleting (unlink) an open file raises WinError 32, but in-place
    # truncation is supported and triggers curr_stat.st_size < trace_f.tell()
    new_event = {
        "Timestamp": "2026-10-22 10:00:05.000",
        "EventType": "ProcessStart",
        "ProcessID": 8888,
        "ParentProcessID": 1,
        "ImageFileName": "rotated.exe",
    }
    with open(traces_path, "w", encoding="utf-8") as f:
        f.write(json.dumps(new_event) + "\n")

    time.sleep(0.3)
    worker.stop()

    assert registry.get(8888) is not None


def test_ingestion_batches_stat_and_sets_caught_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """os.stat is called far fewer times than lines, and is_caught_up sets on EOF."""
    import os

    traces_path = tmp_path / "traces_500.jsonl"
    events = [
        {
            "Timestamp": "2026-10-22 10:00:00.000",
            "EventType": "FileIOCreate",
            "ProcessID": 4000,
            "FileName": f"C:\\tmp\\f{i}.txt",
        }
        for i in range(500)
    ]
    traces_path.write_text(
        "".join(json.dumps(e) + "\n" for e in events), encoding="utf-8"
    )

    stat_calls = 0
    real_stat = os.stat

    def counting_stat(path: object, *args: object, **kwargs: object) -> os.stat_result:
        nonlocal stat_calls
        if str(path) == str(traces_path):
            stat_calls += 1
        return real_stat(path, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "stat", counting_stat)

    registry = ProcessRegistry()
    worker = EventIngestionWorker(
        traces_path=traces_path,
        registry=registry,
        read_from_beginning=True,
        poll_interval_s=0.02,
    )
    assert worker.is_caught_up is False
    worker.start()

    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline and not worker.is_caught_up:
        time.sleep(0.02)

    worker.stop()
    assert worker.events_processed == 500
    assert worker.is_caught_up is True
    assert stat_calls < 50


def test_ingestion_pipe_mode_bom_stats_and_no_dump(tmp_path: Path) -> None:
    """Pipe mode handles UTF-8 BOM, computes traces stats, and avoids disk file."""
    import io
    import threading

    lines = [
        b"\xef\xbb\xbf"
        + json.dumps(
            {
                "Timestamp": "2026-10-22 10:00:00.000",
                "EventType": "ProcessStart",
                "ProcessID": 6100,
                "ParentProcessID": 1,
                "ImageFileName": "pipe_app.exe",
            }
        ).encode("utf-8")
        + b"\n",
        json.dumps(
            {
                "Timestamp": "2026-10-22 10:00:01.000",
                "EventType": "FileIOCreate",
                "ProcessID": 6100,
                "FileName": "C:\\a.txt",
            }
        ).encode("utf-8")
        + b"\n",
        json.dumps(
            {
                "Timestamp": "2026-10-22 10:00:02.000",
                "EventType": "FileIOWrite",
                "ProcessID": 6100,
                "FileName": "C:\\a.txt",
            }
        ).encode("utf-8")
        + b"\n",
    ]

    class _Provider:
        def __init__(self) -> None:
            self.served = False
            self.done = threading.Event()

        def wait_for_stdout(
            self, last_gen: int, timeout_s: float = 0.25
        ) -> tuple[int, io.BytesIO | None]:
            if not self.served and last_gen == 0:
                self.served = True
                return 1, io.BytesIO(b"".join(lines))
            self.done.set()
            time.sleep(min(timeout_s, 0.02))
            return last_gen, None

    provider = _Provider()
    registry = ProcessRegistry()
    worker = EventIngestionWorker(
        traces_path=None,
        registry=registry,
        stream_provider=provider,
        dump_traces_path=None,
    )
    worker.start()
    assert provider.done.wait(timeout=2.0)
    time.sleep(0.05)
    worker.stop()

    proc = registry.get(6100)
    assert proc is not None
    assert proc.image_file_name == "pipe_app.exe"
    assert len(proc.events) == 3

    stats = worker.get_traces_stats()
    assert stats["size_bytes"] == sum(len(x) for x in lines)
    assert stats["line_count"] == 3
    assert stats["avg_eps"] > 0
    assert list(tmp_path.iterdir()) == []


def test_ingestion_pipe_mode_tee_dump_and_reconnect(tmp_path: Path) -> None:
    """Pipe mode writes tee dump and reconnects cleanly across generations."""
    import io

    dump_path = tmp_path / "tee_traces.jsonl"
    gen1_data = (
        json.dumps(
            {
                "Timestamp": "2026-10-22 10:00:00.000",
                "EventType": "ProcessStart",
                "ProcessID": 6200,
                "ParentProcessID": 1,
                "ImageFileName": "gen1.exe",
            }
        ).encode("utf-8")
        + b"\n"
    )
    gen2_data = (
        json.dumps(
            {
                "Timestamp": "2026-10-22 10:00:01.000",
                "EventType": "ProcessStart",
                "ProcessID": 6201,
                "ParentProcessID": 1,
                "ImageFileName": "gen2.exe",
            }
        ).encode("utf-8")
        + b"\n"
    )

    class _RestartProvider:
        def __init__(self) -> None:
            self.step = 0

        def wait_for_stdout(
            self, last_gen: int, timeout_s: float = 0.25
        ) -> tuple[int, io.BytesIO | None]:
            if last_gen == 0:
                self.step = 1
                return 1, io.BytesIO(gen1_data)
            if last_gen == 1:
                self.step = 2
                return 2, io.BytesIO(gen2_data)
            time.sleep(min(timeout_s, 0.02))
            return last_gen, None

    provider = _RestartProvider()
    registry = ProcessRegistry()
    worker = EventIngestionWorker(
        traces_path=None,
        registry=registry,
        stream_provider=provider,
        dump_traces_path=dump_path,
    )
    worker.start()

    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline and worker.events_processed < 2:
        time.sleep(0.02)

    worker.stop()
    assert worker.events_processed == 2
    assert registry.get(6200) is not None
    assert registry.get(6201) is not None
    assert dump_path.exists()
    dumped_lines = dump_path.read_text(encoding="utf-8").splitlines()
    assert len(dumped_lines) == 2


def test_ingestion_pipe_mode_is_caught_up() -> None:
    """Pipe mode is_caught_up reflects stream lag vs quiet/real-time state."""
    from datetime import datetime, timedelta

    registry = ProcessRegistry()
    worker = EventIngestionWorker(
        traces_path=None,
        registry=registry,
        stream_provider=object(),
    )
    # No lines yet -> caught up
    assert worker.is_caught_up is True

    # Recent line + lagged event timestamp (5s elapsed in monotonic ETW clock) -> False
    old_ts = datetime.now() - timedelta(seconds=5.0)
    registry.register_process_start(6300, 1, "lag.exe", old_ts)
    registry._session_mono -= 5.0
    worker._last_line_monotonic = time.monotonic()
    assert worker.is_caught_up is False

    # Idle pipe (>= 0.25s without lines) -> caught up (True)
    worker._last_line_monotonic = time.monotonic() - 0.5
    assert worker.is_caught_up is True

    # Recent line + near-real-time event timestamp (< 2s behind) -> caught up (True)
    registry.sync_session_clock()
    worker._last_line_monotonic = time.monotonic()
    registry.register_process_start(6301, 1, "live.exe", datetime.now())
    assert worker.is_caught_up is True
