"""Horizon timer and cascade detection scheduler."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from datetime import datetime
from typing import Any

from src.orchestrator.audit import AuditLogger
from src.orchestrator.features_adapter import FeaturesAdapter
from src.orchestrator.inference import InferenceEngine
from src.orchestrator.registry import ProcessRegistry
from src.orchestrator.response import ResponseEngine

logger = logging.getLogger("orchestrator.scheduler")


class HorizonScheduler:
    """Queries processes reaching cascade horizon windows and executes detection."""

    def __init__(
        self,
        registry: ProcessRegistry,
        features_adapter: FeaturesAdapter,
        inference_engine: InferenceEngine,
        response_engine: ResponseEngine,
        audit_logger: AuditLogger,
        horizon: float | None = None,
        horizons: list[float] | None = None,
        interval_s: float = 0.2,
        process_ttl_s: float = 300.0,
        is_caught_up_fn: Callable[[], bool] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.registry = registry
        self.features_adapter = features_adapter
        self.inference_engine = inference_engine
        self.response_engine = response_engine
        self.audit_logger = audit_logger

        if horizons is not None:
            self.horizons = sorted(horizons)
        elif horizon is not None:
            self.horizons = [float(horizon)]
        else:
            self.horizons = [5.0, 10.0, 30.0]

        self.horizon = self.horizons[0]
        self.interval_s = interval_s
        self.process_ttl_s = process_ttl_s
        self._is_caught_up_fn = is_caught_up_fn
        self._clock = clock

        set_max_h = getattr(self.registry, "set_max_horizon", None)
        if callable(set_max_h) and self.horizons:
            set_max_h(max(self.horizons))

        self._stop_requested = threading.Event()
        self._thread: threading.Thread | None = None

    def _extract_top_signals(self, raw_features: dict[str, Any]) -> dict[str, Any]:
        """Extract a small summary of interesting signals for audit logging."""
        interesting_keys = [
            "n_events",
            "n_ProcessStart",
            "n_children_spawned",
            "max_tree_depth",
            "n_fio_create",
            "n_fio_write",
            "frac_exec_ext_created",
            "n_reg_create",
            "n_reg_persistence",
            "n_reg_defender_tamper",
            "events_per_sec",
        ]
        return {k: raw_features[k] for k in interesting_keys if k in raw_features}

    def _tick(self) -> None:
        """Run an evaluation pass over candidate processes across cascade horizons."""
        if self._clock is not None:
            now: datetime | None = datetime.fromtimestamp(self._clock())
        elif self._is_caught_up_fn is None or self._is_caught_up_fn():
            etw_ts = self.registry.current_etw_time()
            now = (
                datetime.fromtimestamp(etw_ts)
                if isinstance(etw_ts, (int, float))
                else datetime.now()
            )
        else:
            now = self.registry.latest_event_time

        if now is None:
            self.registry.cleanup_old_processes(max_age_seconds=self.process_ttl_s)
            return

        for h in self.horizons:
            if self._stop_requested.is_set():
                break

            candidates = self.registry.get_candidate_roots_for_horizon(h, now)

            for proc in candidates:
                if self._stop_requested.is_set():
                    break

                if not proc.is_alive:
                    continue

                target_pid = proc.pid
                start_time = proc.start_time
                if start_time is None:
                    continue

                lifetime_s = (now - start_time).total_seconds()
                scheduling_jitter_ms = round(max(0.0, (lifetime_s - h) * 1000.0), 3)
                evaluation_started = time.perf_counter()

                # 1. Hunt target process and all its recursive descendants
                hunt_started = time.perf_counter()
                all_pids, all_events = self.registry.hunt_process_tree(target_pid)
                hunt_ms = round((time.perf_counter() - hunt_started) * 1000.0, 3)
                descendant_pids = [p for p in all_pids if p != target_pid]

                logger.info(
                    "Evaluating PID %d (%s) at cascade horizon %.1fs "
                    "(life=%.2fs, evs=%d, ch=%d)",
                    target_pid,
                    proc.image_file_name,
                    h,
                    lifetime_s,
                    len(all_events),
                    len(descendant_pids),
                )

                # 2. Extract features and construct DMatrix for window h
                try:
                    features_started = time.perf_counter()
                    target_features = None
                    models_dict = getattr(self.inference_engine, "models", None)
                    if isinstance(models_dict, dict) and h in models_dict:
                        target_features = getattr(models_dict[h], "feature_names", None)
                    else:
                        main_model = getattr(self.inference_engine, "model", None)
                        if main_model is not None:
                            target_features = getattr(main_model, "feature_names", None)

                    dmatrix, raw_features = self.features_adapter.build_feature_matrix(
                        all_events, start_time, h, feature_names=target_features
                    )
                    features_ms = round(
                        (time.perf_counter() - features_started) * 1000.0, 3
                    )
                except Exception as e:
                    logger.error(
                        "Feature extraction failed for PID %d at horizon %.1fs: %s",
                        target_pid,
                        h,
                        e,
                        exc_info=True,
                    )
                    continue

                if raw_features.get("n_events", 0) == 0:
                    logger.debug(
                        "Skipping eval for PID %d at horizon %.1fs (0 events)",
                        target_pid,
                        h,
                    )
                    continue

                # 3. Model inference using the model for horizon h
                try:
                    inference_started = time.perf_counter()
                    probability, is_malicious = self.inference_engine.predict(
                        dmatrix, horizon=h
                    )
                    inference_ms = round(
                        (time.perf_counter() - inference_started) * 1000.0, 3
                    )
                except Exception as e:
                    logger.error(
                        "Inference failed for PID %d at horizon %.1fs: %s",
                        target_pid,
                        h,
                        e,
                        exc_info=True,
                    )
                    continue

                active_threshold = self.inference_engine.get_threshold(h)
                top_signals = self._extract_top_signals(raw_features)

                # 4. Response & Audit
                if is_malicious:
                    logger.warning(
                        "MALWARE ALERT! PID %d (%s) proba=%.4f >= thresh=%.4f "
                        "(horizon=%.1fs)",
                        target_pid,
                        proc.image_file_name,
                        probability,
                        active_threshold,
                        h,
                    )

                    # Forcibly terminate root PID and all its descendants
                    kill_started = time.perf_counter()
                    term_info = self.response_engine.terminate_process_tree(
                        target_pid, set(descendant_pids)
                    )
                    kill_ms = round((time.perf_counter() - kill_started) * 1000.0, 3)

                    # Update registry status
                    self.registry.mark_killed(all_pids)
                    self.registry.mark_evaluated(target_pid, h, is_malicious=True)

                    # Audit log
                    timings_ms = {
                        "scheduling_jitter_ms": scheduling_jitter_ms,
                        "hunt_ms": hunt_ms,
                        "features_ms": features_ms,
                        "inference_ms": inference_ms,
                        "kill_ms": kill_ms,
                        "total_eval_ms": round(
                            (time.perf_counter() - evaluation_started) * 1000.0, 3
                        ),
                    }
                    self.audit_logger.log_decision(
                        target_pid=target_pid,
                        image_name=proc.image_file_name,
                        ppid=proc.ppid,
                        descendant_pids=descendant_pids,
                        horizon=h,
                        lifetime_s=lifetime_s,
                        probability=probability,
                        threshold=active_threshold,
                        verdict="MALICIOUS",
                        action="BLOCKED_AND_KILLED",
                        termination_info=term_info,
                        top_signals=top_signals,
                        timings_ms=timings_ms,
                    )
                else:
                    # Legitimate process continues running to next cascade stage
                    self.registry.mark_evaluated(target_pid, h, is_malicious=False)

                    # Audit log
                    timings_ms = {
                        "scheduling_jitter_ms": scheduling_jitter_ms,
                        "hunt_ms": hunt_ms,
                        "features_ms": features_ms,
                        "inference_ms": inference_ms,
                        "kill_ms": 0.0,
                        "total_eval_ms": round(
                            (time.perf_counter() - evaluation_started) * 1000.0, 3
                        ),
                    }
                    self.audit_logger.log_decision(
                        target_pid=target_pid,
                        image_name=proc.image_file_name,
                        ppid=proc.ppid,
                        descendant_pids=descendant_pids,
                        horizon=h,
                        lifetime_s=lifetime_s,
                        probability=probability,
                        threshold=active_threshold,
                        verdict="BENIGN",
                        action="ALLOWED",
                        top_signals=top_signals,
                        timings_ms=timings_ms,
                    )

        # Cleanup old stopped processes
        self.registry.cleanup_old_processes(max_age_seconds=self.process_ttl_s)

    def _loop(self) -> None:
        """Main timer loop."""
        horizons_str = ", ".join(f"{h:.1f}s" for h in self.horizons)
        logger.info(
            "HorizonScheduler running (cascade horizons: [%s], interval=%.2fs)...",
            horizons_str,
            self.interval_s,
        )
        while not self._stop_requested.is_set():
            try:
                self._tick()
            except Exception as e:
                logger.error("Error in scheduler tick: %s", e, exc_info=True)

            self._stop_requested.wait(self.interval_s)
        logger.info("HorizonScheduler loop terminated.")

    def start(self) -> None:
        """Start scheduler thread."""
        self._stop_requested.clear()
        self._thread = threading.Thread(
            target=self._loop,
            name="HorizonSchedulerThread",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        """Stop scheduler."""
        self._stop_requested.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
