"""Real-time event streaming and ingestion from traces.jsonl into ProcessRegistry."""

from __future__ import annotations

import contextlib
import json
import logging
import os
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, BinaryIO, TextIO

from src.features import parse_ts
from src.orchestrator.registry import ProcessRegistry

logger = logging.getLogger("orchestrator.ingestion")


class EventIngestionWorker:
    """Ingests ETW JSONL records from a stdout pipe or traces.jsonl file."""

    def __init__(
        self,
        traces_path: Path | None = None,
        registry: ProcessRegistry | None = None,
        read_from_beginning: bool = False,
        poll_interval_s: float = 0.05,
        stream_provider: Any | None = None,
        dump_traces_path: Path | None = None,
    ) -> None:
        if registry is None:
            raise ValueError("registry must not be None")
        self.traces_path = traces_path
        self.registry = registry
        self.read_from_beginning = read_from_beginning
        self.poll_interval_s = poll_interval_s
        self.stream_provider = stream_provider
        self.dump_traces_path = dump_traces_path

        self._stop_requested = threading.Event()
        self._caught_up = threading.Event()
        self._thread: threading.Thread | None = None
        self._stats_lock = threading.Lock()
        self.events_processed = 0
        self.parse_errors = 0
        self.bytes_processed = 0
        self._started_monotonic: float | None = None
        self._last_line_monotonic: float | None = None

    @property
    def is_caught_up(self) -> bool:
        """Return True if the reader has caught up with the incoming stream."""
        if self.stream_provider is None:
            return self._caught_up.is_set()
        with self._stats_lock:
            last_line = self._last_line_monotonic
        if last_line is None:
            return True
        if time.monotonic() - last_line >= 0.25:
            return True
        latest = self.registry.latest_event_time
        if latest is not None:
            etw_now = self.registry.current_etw_time()
            if etw_now - latest.timestamp() < 2.0:
                return True
        return False

    def get_traces_stats(self) -> dict[str, float | int]:
        """Return stream/file throughput statistics matching benchmarks schema."""
        with self._stats_lock:
            size_bytes = self.bytes_processed
            line_count = self.events_processed
            started = self._started_monotonic
        duration = (
            max(time.monotonic() - started, 1e-9) if started is not None else 1e-9
        )
        size_mb = size_bytes / (1024 * 1024)
        return {
            "size_bytes": size_bytes,
            "size_mb": size_mb,
            "line_count": line_count,
            "avg_write_mb_min": size_mb / duration * 60.0,
            "avg_eps": line_count / duration,
        }

    def _ingest_line(self, raw_line: str) -> None:
        """Parse a single JSONL line and update the registry."""
        raw_line = raw_line.strip()
        if not raw_line:
            return

        try:
            event = json.loads(raw_line)
        except json.JSONDecodeError:
            self.parse_errors += 1
            return

        if not isinstance(event, dict):
            return

        event_type = event.get("EventType", "")
        pid_raw = event.get("ProcessID")
        if pid_raw is None:
            return

        try:
            pid = int(pid_raw)
        except (ValueError, TypeError):
            return

        # Parse timestamp
        ts_str = event.get("Timestamp")
        ts = None
        if ts_str:
            try:
                ts = parse_ts(ts_str)
            except Exception:
                ts = datetime.now()
        else:
            ts = datetime.now()

        # Update registry based on event type
        if event_type == "ProcessStart":
            ppid = int(event.get("ParentProcessID") or 0)
            image = str(event.get("ImageFileName") or "")
            self.registry.register_process_start(pid, ppid, image, ts)
        elif event_type == "ProcessStop":
            exit_code = event.get("ExitCode")
            self.registry.register_process_stop(pid, ts, exit_code)

        # Store event
        self.registry.add_event(pid, event, timestamp=ts)
        with self._stats_lock:
            self.events_processed += 1

    def _pipe_loop(self) -> None:
        """Read JSONL events directly from stream_provider stdout pipe."""
        provider = self.stream_provider
        if provider is None:
            return

        logger.info("Event ingestion pipe loop started.")
        with self._stats_lock:
            self._started_monotonic = time.monotonic()

        dump_f: BinaryIO | None = None
        if self.dump_traces_path is not None:
            self.dump_traces_path.parent.mkdir(parents=True, exist_ok=True)
            dump_f = open(self.dump_traces_path, "wb")  # noqa: SIM115

        current_gen = 0
        try:
            while not self._stop_requested.is_set():
                gen, stream = provider.wait_for_stdout(current_gen, timeout_s=0.25)
                if stream is None:
                    continue

                current_gen = gen
                partial_bytes = b""
                while not self._stop_requested.is_set():
                    try:
                        raw_data = stream.readline()
                    except (OSError, ValueError):
                        break

                    if not raw_data:
                        break

                    raw_bytes = (
                        raw_data.encode("utf-8")
                        if isinstance(raw_data, str)
                        else raw_data
                    )
                    now_mono = time.monotonic()
                    with self._stats_lock:
                        self.bytes_processed += len(raw_bytes)
                        self._last_line_monotonic = now_mono

                    if dump_f is not None:
                        dump_f.write(raw_bytes)

                    if raw_bytes.endswith(b"\n"):
                        full_bytes = partial_bytes + raw_bytes
                        partial_bytes = b""
                        line = full_bytes.decode("utf-8", errors="replace").lstrip(
                            "\ufeff"
                        )
                        self._ingest_line(line)
                    else:
                        partial_bytes += raw_bytes
        except Exception as e:
            if not self._stop_requested.is_set():
                logger.error("Error in event ingestion pipe loop: %s", e, exc_info=True)
        finally:
            if dump_f is not None:
                with contextlib.suppress(Exception):
                    dump_f.flush()
                    dump_f.close()

        logger.info(
            "Event ingestion terminated. Processed %d events.",
            self.events_processed,
        )

    def _check_rotation(
        self, trace_f: TextIO, last_inode: int
    ) -> tuple[TextIO, int, bool]:
        """Check whether traces_path was rotated or truncated; reopen if needed."""
        if self.traces_path is None:
            return trace_f, last_inode, False
        with contextlib.suppress(Exception):
            curr_stat = os.stat(self.traces_path)
            if curr_stat.st_ino != last_inode or curr_stat.st_size < trace_f.tell():
                logger.info("Traces file rotated or truncated. Reopening...")
                trace_f.close()
                new_f = open(  # noqa: SIM115
                    self.traces_path,
                    encoding="utf-8",
                    errors="replace",
                )
                new_inode = os.fstat(new_f.fileno()).st_ino
                return new_f, new_inode, True
        return trace_f, last_inode, False

    def _tail_loop(self) -> None:
        """Tail file continuously, handling file creation and rotation."""
        if self.traces_path is None:
            logger.error("Event ingestion file loop started without traces_path.")
            return

        logger.info("Event ingestion loop started for: %s", self.traces_path)
        with self._stats_lock:
            self._started_monotonic = time.monotonic()

        # Wait for file to exist
        while not self._stop_requested.is_set():
            if self.traces_path.exists():
                break
            time.sleep(0.2)

        if self._stop_requested.is_set():
            return

        try:
            trace_f: TextIO = open(self.traces_path, encoding="utf-8", errors="replace")  # noqa: SIM115
            if not self.read_from_beginning:
                trace_f.seek(0, os.SEEK_END)

            partial_line = ""
            last_inode = os.fstat(trace_f.fileno()).st_ino
            last_rotation_check = time.monotonic()

            try:
                while not self._stop_requested.is_set():
                    now_mono = time.monotonic()
                    if now_mono - last_rotation_check >= 1.0:
                        last_rotation_check = now_mono
                        trace_f, last_inode, reopened = self._check_rotation(
                            trace_f, last_inode
                        )
                        if reopened:
                            partial_line = ""
                            continue

                    line = trace_f.readline()
                    if line:
                        self._caught_up.clear()
                        if line.endswith("\n"):
                            full_line = partial_line + line
                            partial_line = ""
                            with self._stats_lock:
                                self.bytes_processed += len(full_line.encode("utf-8"))
                            self._ingest_line(full_line)
                        else:
                            partial_line += line
                    else:
                        last_rotation_check = time.monotonic()
                        trace_f, last_inode, reopened = self._check_rotation(
                            trace_f, last_inode
                        )
                        if reopened:
                            partial_line = ""
                            continue
                        self._caught_up.set()
                        time.sleep(self.poll_interval_s)
            finally:
                trace_f.close()

        except Exception as e:
            if not self._stop_requested.is_set():
                logger.error("Error in event ingestion tail loop: %s", e, exc_info=True)

        logger.info(
            "Event ingestion terminated. Processed %d events.",
            self.events_processed,
        )

    def start(self) -> None:
        """Start the ingestion thread."""
        self._stop_requested.clear()
        target = (
            self._pipe_loop if self.stream_provider is not None else self._tail_loop
        )
        self._thread = threading.Thread(
            target=target,
            name="EventIngestionThread",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        """Stop ingestion worker."""
        self._stop_requested.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
