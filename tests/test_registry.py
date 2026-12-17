"""Unit tests for ProcessRegistry and ProcessRecord."""

from __future__ import annotations

import threading
from datetime import datetime, timedelta

import pytest
from src.orchestrator.registry import ProcessRecord, ProcessRegistry, ProcessStatus


@pytest.fixture
def registry() -> ProcessRegistry:
    return ProcessRegistry(max_events_per_proc=100)


@pytest.fixture
def now() -> datetime:
    return datetime.now()


def test_process_record_status() -> None:
    """Test process record lifecycle and status transitions."""
    proc = ProcessRecord(pid=100)
    assert proc.status == ProcessStatus.ACTIVE
    assert proc.is_alive

    proc.status = ProcessStatus.STOPPED
    assert not proc.is_alive

    proc.status = ProcessStatus.KILLED
    assert not proc.is_alive

    proc.status = ProcessStatus.EVALUATED_BENIGN
    assert proc.is_alive

    proc.status = ProcessStatus.MALICIOUS
    # Malicious process is still running until explicitly killed
    assert proc.is_alive


def test_register_start_and_stop(registry: ProcessRegistry, now: datetime) -> None:
    """Test normal process start and stop recording."""
    proc = registry.register_process_start(
        pid=1001,
        ppid=1,
        image_file_name="app.exe",
        timestamp=now,
    )
    assert proc.pid == 1001
    assert proc.ppid == 1
    assert proc.image_file_name == "app.exe"
    assert proc.status == ProcessStatus.ACTIVE

    stop_time = now + timedelta(seconds=10)
    registry.register_process_stop(pid=1001, timestamp=stop_time, exit_code=0)
    assert proc.stop_time == stop_time
    assert proc.exit_code == 0
    assert proc.status == ProcessStatus.STOPPED


def test_killed_status_not_overwritten_by_stop(
    registry: ProcessRegistry, now: datetime
) -> None:
    """Ensure killed status survives a later ProcessStop event."""
    registry.register_process_start(
        pid=2001, ppid=1, image_file_name="bad.exe", timestamp=now
    )
    registry.mark_killed({2001})
    proc = registry.get(2001)
    assert proc is not None
    assert proc.status == ProcessStatus.KILLED

    # Later ProcessStop arrives
    registry.register_process_stop(
        pid=2001, timestamp=now + timedelta(seconds=1), exit_code=-9
    )
    assert proc.status == ProcessStatus.KILLED


def test_out_of_order_events(registry: ProcessRegistry, now: datetime) -> None:
    """Test child registration before parent, and events before ProcessStart."""
    # 1. Event arrives before ProcessStart
    registry.add_event(
        3001,
        {
            "Timestamp": now.strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "FileIOCreate",
            "ProcessID": 3001,
        },
    )
    proc = registry.get(3001)
    assert proc is not None
    assert len(proc.events) == 1

    # 2. ProcessStart arrives later
    registry.register_process_start(
        pid=3001, ppid=3000, image_file_name="test.exe", timestamp=now
    )
    assert proc.image_file_name == "test.exe"

    # 3. Parent registered after child
    parent = registry.register_process_start(
        pid=3000, ppid=1, image_file_name="parent.exe", timestamp=now
    )
    assert 3001 in parent.children


def test_hunt_tree_linear_and_branching(
    registry: ProcessRegistry, now: datetime
) -> None:
    """Test tree hunting for deep hierarchies and branching."""
    # Tree:
    #        10 (root)
    #       /  \
    #      20   30
    #     /
    #    40
    t0 = now
    registry.register_process_start(10, 1, "root.exe", t0)
    registry.register_process_start(20, 10, "child1.exe", t0 + timedelta(seconds=1))
    registry.register_process_start(30, 10, "child2.exe", t0 + timedelta(seconds=2))
    registry.register_process_start(40, 20, "grandchild.exe", t0 + timedelta(seconds=3))

    registry.add_event(
        40,
        {
            "Timestamp": (t0 + timedelta(seconds=4)).strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "FileIOWrite",
            "ProcessID": 40,
        },
    )
    registry.add_event(
        10,
        {
            "Timestamp": (t0 + timedelta(seconds=1)).strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "FileIOCreate",
            "ProcessID": 10,
        },
    )

    pids, events = registry.hunt_process_tree(10)
    assert pids == {10, 20, 30, 40}
    assert len(events) == 2
    # Check chronological ordering
    assert events[0]["ProcessID"] == 10
    assert events[1]["ProcessID"] == 40

    # Hunting from child2 (30) returns only {30}
    pids_sub, _ = registry.hunt_process_tree(30)
    assert pids_sub == {30}


def test_candidate_roots_filter(registry: ProcessRegistry, now: datetime) -> None:
    """Test criteria for selecting candidate processes for horizon evaluation."""
    t0 = now
    # Candidate 1: age 5.5s (eligible for horizon 5.0)
    registry.register_process_start(100, 1, "proc1.exe", t0 - timedelta(seconds=5.5))

    # Candidate 2: age 2.0s (not eligible for horizon 5.0)
    registry.register_process_start(200, 1, "proc2.exe", t0 - timedelta(seconds=2.0))

    # Candidate 3: age 6.0s but already evaluated for 5.0
    p3 = registry.register_process_start(
        300, 1, "proc3.exe", t0 - timedelta(seconds=6.0)
    )
    p3.evaluated_horizons.add(5.0)

    # Candidate 4: age 6.0s but already killed
    p4 = registry.register_process_start(
        400, 1, "proc4.exe", t0 - timedelta(seconds=6.0)
    )
    p4.status = ProcessStatus.KILLED

    # Candidate 5: Background process with only syscall events and no ProcessStart
    registry.add_event(
        500,
        {
            "Timestamp": (t0 - timedelta(seconds=10.0)).strftime(
                "%Y-%m-%d %H:%M:%S.%f"
            ),
            "EventType": "FileIOCreate",
            "ProcessID": 500,
        },
    )

    candidates = registry.get_candidate_roots_for_horizon(5.0, t0)
    candidate_pids = {c.pid for c in candidates}
    assert candidate_pids == {100}


def test_mark_evaluated(registry: ProcessRegistry, now: datetime) -> None:
    """Test mark_evaluated status updates for benign and malicious."""
    p1 = registry.register_process_start(10, 1, "benign.exe", now)
    registry.mark_evaluated(10, 5.0, is_malicious=False)
    assert 5.0 in p1.evaluated_horizons
    assert p1.status == ProcessStatus.EVALUATED_BENIGN

    p2 = registry.register_process_start(20, 1, "bad.exe", now)
    registry.mark_evaluated(20, 5.0, is_malicious=True)
    assert 5.0 in p2.evaluated_horizons
    assert p2.status == ProcessStatus.MALICIOUS


def test_cleanup_old_processes(registry: ProcessRegistry, now: datetime) -> None:
    """Test pruning stopped processes exceeding TTL while preserving active."""
    old_time = now - timedelta(seconds=500)
    # Active process - should NOT be removed
    registry.register_process_start(10, 1, "active.exe", old_time)

    # Recently stopped process - should NOT be removed (TTL=300s)
    registry.register_process_start(20, 1, "recent_stop.exe", old_time)
    registry.register_process_stop(20, now - timedelta(seconds=50))

    # Ancient stopped process - SHOULD be removed
    registry.register_process_start(30, 1, "ancient_stop.exe", old_time)
    registry.register_process_stop(30, now - timedelta(seconds=400))

    removed = registry.cleanup_old_processes(max_age_seconds=300.0)
    assert removed == 1
    assert registry.get(10) is not None
    assert registry.get(20) is not None
    assert registry.get(30) is None


def test_concurrent_access(registry: ProcessRegistry, now: datetime) -> None:
    """Test thread safety under simultaneous readers and writers."""
    errors: list[Exception] = []

    def writer(start_pid: int) -> None:
        try:
            for i in range(100):
                pid = start_pid + i
                registry.register_process_start(pid, 1, "test.exe", now)
                registry.add_event(
                    pid,
                    {
                        "Timestamp": now.strftime("%Y-%m-%d %H:%M:%S.%f"),
                        "EventType": "FileIOCreate",
                        "ProcessID": pid,
                    },
                )
        except Exception as e:
            errors.append(e)

    def reader() -> None:
        try:
            for _ in range(50):
                registry.get_candidate_roots_for_horizon(
                    5.0, now + timedelta(seconds=10)
                )
                registry.hunt_process_tree(1000)
        except Exception as e:
            errors.append(e)

    threads = [
        threading.Thread(target=writer, args=(1000,)),
        threading.Thread(target=writer, args=(2000,)),
        threading.Thread(target=reader),
        threading.Thread(target=reader),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors


def test_unstarted_event_buffer_limits(
    registry: ProcessRegistry, now: datetime
) -> None:
    """Test buffer cap for events arriving before ProcessStart and TTL cleanup."""
    t0 = now
    # 1. Add 60 events without ProcessStart -> must cap at max_unstarted_events (50)
    for i in range(60):
        registry.add_event(
            5000,
            {
                "Timestamp": (t0 + timedelta(milliseconds=i * 10)).strftime(
                    "%Y-%m-%d %H:%M:%S.%f"
                ),
                "EventType": "FileIOCreate",
                "ProcessID": 5000,
            },
        )
    proc = registry.get(5000)
    assert proc is not None
    assert len(proc.events) == 50

    # 2. Add event past unstarted_ttl_s (10s) without ProcessStart -> buffer flushed
    registry.add_event(
        5000,
        {
            "Timestamp": (t0 + timedelta(seconds=11)).strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "FileIOCreate",
            "ProcessID": 5000,
        },
    )
    assert len(proc.events) == 0

    # 3. If ProcessStart arrives, event limit is expanded
    registry.register_process_start(5000, 1, "app.exe", t0 + timedelta(seconds=12))
    assert proc.has_process_start is True
    for i in range(100):
        registry.add_event(
            5000,
            {
                "Timestamp": (t0 + timedelta(seconds=12, milliseconds=i * 10)).strftime(
                    "%Y-%m-%d %H:%M:%S.%f"
                ),
                "EventType": "FileIOCreate",
                "ProcessID": 5000,
            },
        )
    assert len(proc.events) == 100


def test_cleanup_background_processes(registry: ProcessRegistry, now: datetime) -> None:
    """Test purging stale background processes without start and children."""
    t0 = now - timedelta(seconds=100)
    # Background process without ProcessStart and without children
    registry.add_event(
        6001,
        {
            "Timestamp": t0.strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "FileIOCreate",
            "ProcessID": 6001,
        },
    )
    # Background process with a child
    registry.add_event(
        6002,
        {
            "Timestamp": t0.strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "FileIOCreate",
            "ProcessID": 6002,
        },
    )
    registry.register_process_start(7001, 6002, "child.exe", now)

    # Cleanup with background_idle_seconds=60s
    removed = registry.cleanup_old_processes(
        max_age_seconds=300.0, background_idle_seconds=60.0
    )
    assert removed == 1
    assert registry.get(6001) is None
    assert registry.get(6002) is not None  # Preserved as parent of 7001


def test_mark_evaluated_clears_events_at_max_horizon(
    registry: ProcessRegistry, now: datetime
) -> None:
    """Test freeing raw events buffer once benign process completes 30s horizon."""
    proc = registry.register_process_start(8001, 1, "benign.exe", now)
    registry.add_event(
        8001,
        {
            "Timestamp": now.strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "FileIOCreate",
            "ProcessID": 8001,
        },
    )
    assert len(proc.events) == 1

    # Horizon 5s: events retained
    registry.mark_evaluated(8001, 5.0, is_malicious=False)
    assert len(proc.events) == 1

    # Horizon 30s: events cleared to reclaim RAM
    registry.mark_evaluated(8001, 30.0, is_malicious=False)
    assert len(proc.events) == 0
    assert proc.status == ProcessStatus.EVALUATED_BENIGN


def test_stop_without_active_ancestor_releases_events(
    registry: ProcessRegistry, now: datetime
) -> None:
    """Case B1: stopped process with unstarted parent releases events immediately."""
    # Unstarted background parent 100
    registry.add_event(
        100,
        {
            "Timestamp": now.strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "FileIOCreate",
            "ProcessID": 100,
        },
    )
    proc = registry.register_process_start(101, 100, "short.exe", now)
    registry.add_event(
        101,
        {
            "Timestamp": now.strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "FileIOWrite",
            "ProcessID": 101,
        },
    )
    assert len(proc.events) == 1

    stop_ts = now + timedelta(seconds=1)
    registry.register_process_stop(101, stop_ts, exit_code=0)
    # EventIngestionWorker._ingest_line calls add_event after register_process_stop
    registry.add_event(
        101,
        {
            "Timestamp": stop_ts.strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "ProcessStop",
            "ProcessID": 101,
        },
    )

    assert len(proc.events) == 0
    assert proc.events_closed is True
    assert registry.get(101) is proc


def test_long_lived_process_closes_events_at_max_horizon(now: datetime) -> None:
    """After max_horizon_s, events are cleared and future add_event calls ignored."""
    reg_default = ProcessRegistry()
    proc = reg_default.register_process_start(8101, 1, "svc.exe", now)
    reg_default.add_event(
        8101,
        {
            "Timestamp": now.strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "FileIOCreate",
            "ProcessID": 8101,
        },
    )
    reg_default.mark_evaluated(8101, 30.0, is_malicious=False)
    assert len(proc.events) == 0
    assert proc.events_closed is True

    reg_default.add_event(
        8101,
        {
            "Timestamp": (now + timedelta(seconds=35)).strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "FileIOWrite",
            "ProcessID": 8101,
        },
    )
    assert len(proc.events) == 0

    # Custom max_horizon_s=10.0
    reg_custom = ProcessRegistry(max_horizon_s=10.0)
    proc_c = reg_custom.register_process_start(8102, 1, "custom.exe", now)
    reg_custom.add_event(
        8102,
        {
            "Timestamp": now.strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "FileIOCreate",
            "ProcessID": 8102,
        },
    )
    reg_custom.mark_evaluated(8102, 10.0, is_malicious=False)
    assert len(proc_c.events) == 0
    assert proc_c.events_closed is True
    reg_custom.add_event(
        8102,
        {
            "Timestamp": (now + timedelta(seconds=15)).strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "FileIOWrite",
            "ProcessID": 8102,
        },
    )
    assert len(proc_c.events) == 0


def test_dead_child_preserved_while_parent_pending(
    registry: ProcessRegistry, now: datetime
) -> None:
    """Dead child keeps events while parent is alive and pending, then both clear."""
    parent = registry.register_process_start(9000, 1, "parent.exe", now)
    child = registry.register_process_start(9001, 9000, "child.exe", now)
    registry.add_event(
        9001,
        {
            "Timestamp": (now + timedelta(seconds=1)).strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "FileIOCreate",
            "ProcessID": 9001,
        },
    )
    stop_ts = now + timedelta(seconds=2)
    registry.register_process_stop(9001, stop_ts, exit_code=0)
    registry.add_event(
        9001,
        {
            "Timestamp": stop_ts.strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "ProcessStop",
            "ProcessID": 9001,
        },
    )

    assert child.events_closed is False
    assert len(child.events) == 2
    pids, hunted = registry.hunt_process_tree(9000)
    assert pids == {9000, 9001}
    assert len(hunted) == 2

    # Once parent finishes max horizon, both parent and child buffers are released
    registry.mark_evaluated(9000, 30.0, is_malicious=False)
    assert parent.events_closed is True
    assert len(parent.events) == 0
    assert child.events_closed is True
    assert len(child.events) == 0


def test_orphaned_subtree_preserves_living_child_and_its_dead_grandchild(
    registry: ProcessRegistry, now: datetime
) -> None:
    """Case S6: stopped root clears events, living child & dead grandchild wait."""
    root = registry.register_process_start(9100, 1, "launcher.exe", now)
    child = registry.register_process_start(9101, 9100, "payload.exe", now)
    grandchild = registry.register_process_start(9102, 9101, "net.exe", now)

    for pid in (9100, 9101, 9102):
        registry.add_event(
            pid,
            {
                "Timestamp": (now + timedelta(seconds=1)).strftime(
                    "%Y-%m-%d %H:%M:%S.%f"
                ),
                "EventType": "FileIOCreate",
                "ProcessID": pid,
            },
        )

    # Grandchild stops while child is still active
    registry.register_process_stop(9102, now + timedelta(seconds=2), exit_code=0)
    # Root launcher stops while child is still active
    registry.register_process_stop(9100, now + timedelta(seconds=3), exit_code=0)

    assert root.events_closed is True
    assert len(root.events) == 0
    assert child.events_closed is False
    assert len(child.events) == 1
    assert grandchild.events_closed is False
    assert len(grandchild.events) == 1

    # When child finishes max_horizon_s, both child and grandchild release buffers
    registry.mark_evaluated(9101, 30.0, is_malicious=False)
    assert child.events_closed is True
    assert len(child.events) == 0
    assert grandchild.events_closed is True
    assert len(grandchild.events) == 0


def test_mark_killed_and_cleanup_unlinks_parent_children(
    registry: ProcessRegistry, now: datetime
) -> None:
    """mark_killed clears events, survives eval(True), and unlinks on TTL."""
    parent_ts = now - timedelta(seconds=400)
    # Unstarted parent
    registry.add_event(
        9200,
        {
            "Timestamp": parent_ts.strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "FileIOCreate",
            "ProcessID": 9200,
        },
    )
    parent = registry.get(9200)
    assert parent is not None

    child = registry.register_process_start(9201, 9200, "evil.exe", parent_ts)
    registry.add_event(
        9201,
        {
            "Timestamp": parent_ts.strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "FileIOWrite",
            "ProcessID": 9201,
        },
    )
    assert 9201 in parent.children

    registry.mark_killed({9201})
    assert child.status == ProcessStatus.KILLED
    assert child.events_closed is True
    assert len(child.events) == 0

    registry.mark_evaluated(9201, 5.0, is_malicious=True)
    assert child.status == ProcessStatus.KILLED

    # Force stop_time past TTL
    child.stop_time = now - timedelta(seconds=400)
    removed = registry.cleanup_old_processes(
        max_age_seconds=300.0, background_idle_seconds=60.0
    )
    # Both 9201 and unstarted parent 9200 (after unlinking 9201) can be cleaned
    assert removed >= 1
    assert registry.get(9201) is None
    assert 9201 not in parent.children


def test_latest_event_time_monotonic_and_no_reparse(
    registry: ProcessRegistry, now: datetime, monkeypatch: pytest.MonkeyPatch
) -> None:
    """latest_event_time updates monotonically; add_event skips parse_ts if given."""
    import src.orchestrator.registry as reg_mod

    t1 = now
    t2 = now + timedelta(seconds=10)
    t_older = now + timedelta(seconds=3)

    registry.register_process_start(9301, 1, "app.exe", t1)
    assert registry.latest_event_time == t1

    def fail_parse(_ts: str | None) -> datetime:
        raise AssertionError("parse_ts should not be called when timestamp is provided")

    monkeypatch.setattr(reg_mod, "parse_ts", fail_parse)

    registry.add_event(
        9301,
        {"Timestamp": t2.strftime("%Y-%m-%d %H:%M:%S.%f"), "EventType": "FileIOWrite"},
        timestamp=t2,
    )
    assert registry.latest_event_time == t2

    # Out-of-order older timestamp must not move latest_event_time backwards
    registry.add_event(
        9301,
        {
            "Timestamp": t_older.strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "FileIOCreate",
        },
        timestamp=t_older,
    )
    assert registry.latest_event_time == t2

    registry.register_process_stop(9301, t_older, exit_code=0)
    assert registry.latest_event_time == t2


def test_live_session_clock_eliminates_etw_startup_lag_and_wall_jumps(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Session clock eliminates 1.5s ETW startup lag and ignores time.time() jumps."""
    import src.orchestrator.registry as reg_mod

    fake_wall = 1_700_000_000.0
    fake_mono = 10.0
    monkeypatch.setattr(reg_mod.time, "time", lambda: fake_wall)
    monkeypatch.setattr(reg_mod.time, "monotonic", lambda: fake_mono)

    reg = ProcessRegistry()
    reg.sync_session_clock()

    # First event ts=1_700_000_000.0 arrives 1.5s late at mono=11.5
    fake_mono = 11.5
    reg.register_process_start(
        101, 1, "app.exe", datetime.fromtimestamp(1_700_000_000.0)
    )
    assert reg._use_event_offset is False

    # Wall clock jumps +10s and -10s while mono reaches 15.0
    fake_wall = 1_700_000_010.0
    fake_mono = 13.0
    assert reg.current_etw_time() == pytest.approx(1_700_000_003.0)

    fake_wall = 1_699_999_990.0
    fake_mono = 15.0
    assert reg.current_etw_time() == pytest.approx(1_700_000_005.0)


def test_historical_events_auto_enable_event_offset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Historical/synthetic timestamps (>30s from session_now) auto-enable offset."""
    import src.orchestrator.registry as reg_mod

    fake_wall = 1_700_000_000.0
    fake_mono = 50.0
    monkeypatch.setattr(reg_mod.time, "time", lambda: fake_wall)
    monkeypatch.setattr(reg_mod.time, "monotonic", lambda: fake_mono)

    reg = ProcessRegistry()
    reg.sync_session_clock()

    # Historical event at ts=1_600_000_000.0 while mono=50.0 -> offset=1_599_999_950.0
    hist_ts = 1_600_000_000.0
    reg.register_process_start(201, 1, "hist.exe", datetime.fromtimestamp(hist_ts))
    assert reg._use_event_offset is True
    assert reg._etw_mono_offset == pytest.approx(hist_ts - 50.0)
    assert reg.current_etw_time() == pytest.approx(hist_ts)

    # Advance mono by 3.0s -> current_etw_time advances by 3.0s
    fake_mono = 53.0
    assert reg.current_etw_time() == pytest.approx(hist_ts + 3.0)

    # Newer event at ts=hist_ts+5.0 when mono=53.0 -> offset=max(..., hist_ts+5-53)
    reg.add_event(
        201,
        {
            "Timestamp": datetime.fromtimestamp(hist_ts + 5.0).strftime(
                "%Y-%m-%d %H:%M:%S.%f"
            ),
            "EventType": "FileIOCreate",
        },
        timestamp=datetime.fromtimestamp(hist_ts + 5.0),
    )
    assert reg._etw_mono_offset == pytest.approx(hist_ts + 5.0 - 53.0)
    assert reg.current_etw_time() == pytest.approx(hist_ts + 5.0)
