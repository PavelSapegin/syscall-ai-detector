"""In-memory thread-safe process tree and event storage registry."""

from __future__ import annotations

import contextlib
import logging
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

try:
    from enum import StrEnum
except ImportError:
    from enum import Enum

    class StrEnum(str, Enum):  # type: ignore[no-redef]  # noqa: UP042
        pass


from src.features import parse_ts

logger = logging.getLogger("orchestrator.registry")


class ProcessStatus(StrEnum):
    ACTIVE = "ACTIVE"
    EVALUATED_BENIGN = "EVALUATED_BENIGN"
    MALICIOUS = "MALICIOUS"
    KILLED = "KILLED"
    STOPPED = "STOPPED"


@dataclass
class ProcessRecord:
    pid: int
    ppid: int = 0
    image_file_name: str = ""
    start_time: datetime | None = None
    stop_time: datetime | None = None
    exit_code: int | None = None
    status: ProcessStatus = ProcessStatus.ACTIVE
    children: set[int] = field(default_factory=set)
    events: list[dict[str, Any]] = field(default_factory=list)
    evaluated_horizons: set[float] = field(default_factory=set)
    last_event_time: datetime | None = None
    first_event_time: datetime | None = None
    has_process_start: bool = False
    events_closed: bool = False

    @property
    def is_alive(self) -> bool:
        return self.status not in (ProcessStatus.KILLED, ProcessStatus.STOPPED)


class ProcessRegistry:
    """Thread-safe registry for active and recently terminated processes."""

    def __init__(
        self,
        max_events_per_proc: int = 50_000,
        max_unstarted_events: int = 50,
        unstarted_ttl_s: float = 10.0,
        max_horizon_s: float = 30.0,
    ) -> None:
        self._lock = threading.RLock()
        self._processes: dict[int, ProcessRecord] = {}
        self._max_events_per_proc = max_events_per_proc
        self._max_unstarted_events = max_unstarted_events
        self._unstarted_ttl_s = unstarted_ttl_s
        self._max_horizon_s = float(max_horizon_s)
        self._latest_event_time: datetime | None = None
        self._latest_etw_ts: float | None = None
        self._session_wall_ts: float = time.time()
        self._session_mono: float = time.monotonic()
        self._etw_mono_offset: float | None = None
        self._use_event_offset: bool = False

    def sync_session_clock(self) -> None:
        """Anchor monotonic ETW clock to current wall time at session start."""
        with self._lock:
            self._session_wall_ts = time.time()
            self._session_mono = time.monotonic()
            self._etw_mono_offset = None
            self._use_event_offset = False

    @property
    def latest_event_time(self) -> datetime | None:
        """Return the latest observed event timestamp in a thread-safe manner."""
        with self._lock:
            return self._latest_event_time

    def current_etw_time(self) -> float:
        """Return monotonic current time in the ETW event timestamp scale."""
        with self._lock:
            mono = time.monotonic()
            if self._use_event_offset and self._etw_mono_offset is not None:
                base = mono + self._etw_mono_offset
            else:
                base = self._session_wall_ts + max(0.0, mono - self._session_mono)
            if self._latest_etw_ts is not None:
                return max(self._latest_etw_ts, base)
            return base

    def _update_latest_event_time(self, ts: datetime | None) -> None:
        if ts is None:
            return
        ts_epoch = ts.timestamp()
        mono = time.monotonic()
        with self._lock:
            if self._latest_etw_ts is None or ts_epoch > self._latest_etw_ts:
                self._latest_etw_ts = ts_epoch
            if self._latest_event_time is None or ts > self._latest_event_time:
                self._latest_event_time = ts

            session_now = self._session_wall_ts + max(0.0, mono - self._session_mono)
            if self._etw_mono_offset is None and abs(ts_epoch - session_now) > 30.0:
                self._use_event_offset = True
            offset = ts_epoch - mono
            if self._etw_mono_offset is None or offset > self._etw_mono_offset:
                self._etw_mono_offset = offset

    def set_max_horizon(self, max_horizon_s: float) -> None:
        """Update the upper cascade horizon threshold."""
        with self._lock:
            self._max_horizon_s = float(max_horizon_s)

    def get(self, pid: int) -> ProcessRecord | None:
        with self._lock:
            return self._processes.get(pid)

    def get_or_create(self, pid: int) -> ProcessRecord:
        with self._lock:
            if pid not in self._processes:
                self._processes[pid] = ProcessRecord(pid=pid)
            return self._processes[pid]

    def register_process_start(
        self, pid: int, ppid: int, image_file_name: str, timestamp: datetime
    ) -> ProcessRecord:
        """Register a ProcessStart event."""
        with self._lock:
            proc = self.get_or_create(pid)
            if proc.has_process_start and not proc.is_alive:
                if proc.ppid > 0 and proc.ppid != ppid:
                    old_parent = self._processes.get(proc.ppid)
                    if old_parent is not None:
                        old_parent.children.discard(pid)
                proc.children.clear()
                proc.image_file_name = ""
                proc.first_event_time = timestamp
                proc.stop_time = None
                proc.exit_code = None
                proc.evaluated_horizons.clear()
                proc.events.clear()
            proc.events_closed = False
            proc.ppid = ppid
            proc.image_file_name = image_file_name or proc.image_file_name
            proc.start_time = timestamp
            proc.last_event_time = timestamp
            proc.status = ProcessStatus.ACTIVE
            proc.has_process_start = True
            self._update_latest_event_time(timestamp)

            # Link with parent process (handles out-of-order child arrival)
            if ppid > 0:
                self.get_or_create(ppid).children.add(pid)

            logger.debug(
                "Registered ProcessStart: PID=%d, PPID=%d, Image=%s",
                pid,
                ppid,
                proc.image_file_name,
            )
            return proc

    def register_process_stop(
        self, pid: int, timestamp: datetime, exit_code: int | None = None
    ) -> None:
        """Register a ProcessStop event."""
        with self._lock:
            proc = self._processes.get(pid)
            if proc:
                proc.stop_time = timestamp
                proc.exit_code = exit_code
                if proc.status != ProcessStatus.KILLED:
                    proc.status = ProcessStatus.STOPPED
                logger.debug(
                    "Registered ProcessStop: PID=%d, ExitCode=%s",
                    pid,
                    exit_code,
                )
                self._update_latest_event_time(timestamp)
                self._release_events_if_unused(pid)

    def add_event(
        self, pid: int, event: dict[str, Any], timestamp: datetime | None = None
    ) -> None:
        """Add a syscall/ETW event to the process's event buffer."""
        with self._lock:
            proc = self.get_or_create(pid)

            ts: datetime | None = timestamp
            if ts is None:
                ts_str = event.get("Timestamp")
                if ts_str:
                    with contextlib.suppress(Exception):
                        ts = parse_ts(ts_str)
            if ts is not None:
                proc.last_event_time = ts
                if proc.first_event_time is None:
                    proc.first_event_time = ts
                if proc.has_process_start and proc.start_time is None:
                    proc.start_time = ts
                self._update_latest_event_time(ts)

            if proc.has_process_start:
                if (
                    not proc.events_closed
                    and len(proc.events) < self._max_events_per_proc
                ):
                    proc.events.append(event)
            else:
                # Process has no ProcessStart yet (out-of-order ETW or background)
                if (
                    ts is not None
                    and proc.first_event_time is not None
                    and (ts - proc.first_event_time).total_seconds()
                    > self._unstarted_ttl_s
                ):
                    # Out-of-order window expired: flush background event backlog
                    proc.events.clear()
                elif len(proc.events) < self._max_unstarted_events:
                    proc.events.append(event)

    def hunt_process_tree(self, root_pid: int) -> tuple[set[int], list[dict[str, Any]]]:
        """Hunt a process and all its recursive descendants.

        Returns:
            all_pids: set of all PIDs belonging to this process subtree.
            all_events: chronological list of all events generated by the subtree.
        """
        with self._lock:
            all_pids: set[int] = set()
            queue = deque([root_pid])

            while queue:
                curr_pid = queue.popleft()
                if curr_pid in all_pids:
                    continue
                all_pids.add(curr_pid)

                proc = self._processes.get(curr_pid)
                if proc:
                    for child_pid in proc.children:
                        if child_pid not in all_pids:
                            queue.append(child_pid)

            # Collect events from all processes in the subtree
            combined_events: list[dict[str, Any]] = []
            for p in all_pids:
                record = self._processes.get(p)
                if record and record.events:
                    combined_events.extend(record.events)

        # Chronological sort outside self._lock so add_event() is not blocked
        def _sort_key(e: dict[str, Any]) -> float:
            try:
                return parse_ts(e.get("Timestamp")).timestamp()
            except Exception:
                return 0.0

        combined_events.sort(key=_sort_key)
        return all_pids, combined_events

    def get_candidate_roots_for_horizon(
        self, horizon: float, current_time: datetime
    ) -> list[ProcessRecord]:
        """Find active processes whose lifetime reached the horizon window.

        Args:
            horizon: window in seconds (e.g. 5.0)
            current_time: reference datetime

        Returns:
            List of ProcessRecord candidates eligible for feature extraction.
        """
        with self._lock:
            candidates: list[ProcessRecord] = []
            for proc in self._processes.values():
                if not proc.has_process_start:
                    continue
                if proc.start_time is None:
                    continue
                if proc.status in (ProcessStatus.MALICIOUS, ProcessStatus.KILLED):
                    continue
                if horizon in proc.evaluated_horizons:
                    continue

                age = (current_time - proc.start_time).total_seconds()
                if age >= horizon:
                    candidates.append(proc)

            return candidates

    def _is_self_eval_done(self, proc: ProcessRecord) -> bool:
        if not proc.has_process_start:
            return False
        return (
            proc.status
            in (ProcessStatus.STOPPED, ProcessStatus.KILLED, ProcessStatus.MALICIOUS)
            or proc.events_closed
            or any(h >= self._max_horizon_s for h in proc.evaluated_horizons)
        )

    def _has_pending_ancestor(self, pid: int) -> bool:
        proc = self._processes.get(pid)
        curr_pid = proc.ppid if proc is not None else 0
        visited: set[int] = {pid}
        while curr_pid > 0 and curr_pid not in visited:
            visited.add(curr_pid)
            anc = self._processes.get(curr_pid)
            if anc is None:
                break
            if anc.has_process_start and not self._is_self_eval_done(anc):
                return True
            curr_pid = anc.ppid
        return False

    def _release_events_if_unused(self, root_pid: int) -> None:
        if self._has_pending_ancestor(root_pid):
            return

        queue = deque([root_pid])
        visited: set[int] = set()
        while queue:
            curr_pid = queue.popleft()
            if curr_pid in visited:
                continue
            visited.add(curr_pid)

            proc = self._processes.get(curr_pid)
            if proc is None:
                continue

            if proc.has_process_start:
                if not self._is_self_eval_done(proc):
                    continue
                proc.events.clear()
                proc.events_closed = True

            for child_pid in proc.children:
                if child_pid not in visited:
                    queue.append(child_pid)

    def mark_evaluated(self, pid: int, horizon: float, is_malicious: bool) -> None:
        """Mark horizon as evaluated for process."""
        with self._lock:
            proc = self._processes.get(pid)
            if proc:
                proc.evaluated_horizons.add(horizon)
                if is_malicious:
                    if proc.status != ProcessStatus.KILLED:
                        proc.status = ProcessStatus.MALICIOUS
                elif proc.status == ProcessStatus.ACTIVE:
                    proc.status = ProcessStatus.EVALUATED_BENIGN

                if is_malicious or horizon >= self._max_horizon_s:
                    self._release_events_if_unused(pid)

    def mark_killed(self, pids: set[int]) -> None:
        """Mark processes as terminated/killed."""
        with self._lock:
            now = datetime.now()
            for pid in pids:
                proc = self._processes.get(pid)
                if proc:
                    proc.status = ProcessStatus.KILLED
                    proc.stop_time = now
            for pid in pids:
                self._release_events_if_unused(pid)

    def cleanup_old_processes(
        self,
        max_age_seconds: float = 300.0,
        background_idle_seconds: float = 60.0,
    ) -> int:
        """Prune ancient terminated and inactive background processes."""
        now = datetime.now()
        with self._lock:
            to_remove = []
            for pid, proc in self._processes.items():
                # 1. Terminated processes exceeding retention TTL
                if (
                    proc.status
                    in (
                        ProcessStatus.STOPPED,
                        ProcessStatus.KILLED,
                        ProcessStatus.MALICIOUS,
                    )
                    and proc.stop_time
                    and (now - proc.stop_time).total_seconds() > max_age_seconds
                ):
                    to_remove.append(pid)
                    continue

                # 2. Inactive background processes without ProcessStart or children
                if (
                    not proc.has_process_start
                    and len(proc.children) == 0
                    and proc.last_event_time
                    and (now - proc.last_event_time).total_seconds()
                    > background_idle_seconds
                ):
                    to_remove.append(pid)

            for pid in to_remove:
                proc = self._processes.pop(pid)
                if proc.ppid > 0:
                    parent = self._processes.get(proc.ppid)
                    if parent is not None:
                        parent.children.discard(pid)
            return len(to_remove)
