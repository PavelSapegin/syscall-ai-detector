"""Unit tests for HorizonScheduler."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from src.orchestrator.audit import AuditLogger
from src.orchestrator.features_adapter import FeaturesAdapter
from src.orchestrator.inference import InferenceEngine
from src.orchestrator.registry import ProcessRegistry, ProcessStatus
from src.orchestrator.response import ResponseEngine
from src.orchestrator.scheduler import HorizonScheduler


@pytest.fixture
def scheduler_setup(tmp_path: Path, dummy_features_json: Path) -> dict:
    registry = ProcessRegistry()
    adapter = FeaturesAdapter(dummy_features_json)
    inference = MagicMock(spec=InferenceEngine)
    inference.threshold = 0.5
    inference.get_threshold.return_value = 0.5
    response = MagicMock(spec=ResponseEngine)
    response.terminate_process_tree.return_value = {
        "killed": [],
        "already_dead": [999],
        "failed": [],
    }
    audit_path = tmp_path / "audit.jsonl"
    audit = AuditLogger(audit_path)

    scheduler = HorizonScheduler(
        registry=registry,
        features_adapter=adapter,
        inference_engine=inference,
        response_engine=response,
        audit_logger=audit,
        horizon=2.0,
        interval_s=0.05,
    )

    return {
        "registry": registry,
        "adapter": adapter,
        "inference": inference,
        "response": response,
        "audit": audit,
        "audit_path": audit_path,
        "scheduler": scheduler,
    }


def test_scheduler_tick_benign(scheduler_setup: dict) -> None:
    """Test scheduler tick when process is classified as benign."""
    registry: ProcessRegistry = scheduler_setup["registry"]
    inference: MagicMock = scheduler_setup["inference"]
    scheduler: HorizonScheduler = scheduler_setup["scheduler"]
    audit_path: Path = scheduler_setup["audit_path"]

    # Configure inference to return non-malicious
    inference.predict.return_value = (0.15, False)

    # Register process started 3 seconds ago (horizon=2.0)
    t0 = datetime.now() - timedelta(seconds=3.0)
    registry.register_process_start(
        pid=555, ppid=1, image_file_name="calc.exe", timestamp=t0
    )
    registry.add_event(
        555,
        {
            "Timestamp": t0.strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "ProcessStart",
            "ProcessID": 555,
        },
    )

    # Simulate 3.0s elapsed in monotonic ETW time and run single tick
    assert registry._session_mono is not None
    registry._session_mono -= 3.0
    scheduler._tick()

    proc = registry.get(555)
    assert proc is not None
    assert proc.status == ProcessStatus.EVALUATED_BENIGN
    assert 2.0 in proc.evaluated_horizons

    # Audit log was written
    assert audit_path.exists()
    raw_lines = audit_path.read_text(encoding="utf-8").splitlines()
    records = [json.loads(line) for line in raw_lines if line]
    assert len(records) == 1
    assert records[0]["target_pid"] == 555
    assert records[0]["verdict"] == "BENIGN"
    assert records[0]["action"] == "ALLOWED"


def test_scheduler_tick_malicious(scheduler_setup: dict) -> None:
    """Test scheduler tick when process is classified as malicious and terminated."""
    registry: ProcessRegistry = scheduler_setup["registry"]
    inference: MagicMock = scheduler_setup["inference"]
    response: MagicMock = scheduler_setup["response"]
    scheduler: HorizonScheduler = scheduler_setup["scheduler"]
    audit_path: Path = scheduler_setup["audit_path"]

    # Configure inference to return malicious
    inference.predict.return_value = (0.92, True)

    t0 = datetime.now() - timedelta(seconds=3.0)
    registry.register_process_start(
        pid=666, ppid=1, image_file_name="bad.exe", timestamp=t0
    )
    registry.add_event(
        666,
        {
            "Timestamp": t0.strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "ProcessStart",
            "ProcessID": 666,
        },
    )

    # Simulate 3.0s elapsed in monotonic ETW time and run single tick
    assert registry._session_mono is not None
    registry._session_mono -= 3.0
    scheduler._tick()

    proc = registry.get(666)
    assert proc is not None
    assert proc.status in (ProcessStatus.KILLED, ProcessStatus.MALICIOUS)
    assert 2.0 in proc.evaluated_horizons

    # Check response engine was called
    response.terminate_process_tree.assert_called_once()

    # Check audit log
    raw_lines = audit_path.read_text(encoding="utf-8").splitlines()
    records = [json.loads(line) for line in raw_lines if line]
    assert len(records) == 1
    assert records[0]["target_pid"] == 666
    assert records[0]["verdict"] == "MALICIOUS"
    assert records[0]["action"] == "BLOCKED_AND_KILLED"


def test_scheduler_lifecycle(scheduler_setup: dict) -> None:
    """Test starting and stopping scheduler thread."""
    scheduler: HorizonScheduler = scheduler_setup["scheduler"]
    scheduler.start()
    assert scheduler._thread is not None
    assert scheduler._thread.is_alive()

    scheduler.stop()
    assert not scheduler._thread.is_alive()


def test_extract_top_signals(scheduler_setup: dict) -> None:
    """Test extracting summary of key behavioral features for audit log."""
    scheduler: HorizonScheduler = scheduler_setup["scheduler"]
    raw_features = {
        "n_events": 25,
        "n_ProcessStart": 2,
        "n_fio_create": 3,
        "unused_feature": 999,
    }
    signals = scheduler._extract_top_signals(raw_features)
    assert signals["n_events"] == 25
    assert signals["n_ProcessStart"] == 2
    assert signals["n_fio_create"] == 3
    assert "unused_feature" not in signals


def test_scheduler_cascade_progression(
    tmp_path: Path, dummy_features_json: Path
) -> None:
    """Test process progression through cascade: passes 2s, killed on 5s."""
    registry = ProcessRegistry()
    adapter = FeaturesAdapter(dummy_features_json)
    inference = MagicMock(spec=InferenceEngine)

    def mock_predict(dmatrix, horizon=None):
        if horizon == 2.0:
            return 0.1, False
        if horizon == 5.0:
            return 0.95, True
        return 0.99, True

    inference.predict.side_effect = mock_predict
    inference.get_threshold.return_value = 0.5

    response = MagicMock(spec=ResponseEngine)
    response.terminate_process_tree.return_value = {
        "killed": [9001],
        "already_dead": [],
        "failed": [],
    }

    audit_path = tmp_path / "audit_cascade.jsonl"
    audit = AuditLogger(audit_path)

    scheduler = HorizonScheduler(
        registry=registry,
        features_adapter=adapter,
        inference_engine=inference,
        response_engine=response,
        audit_logger=audit,
        horizons=[2.0, 5.0, 10.0],
        interval_s=0.05,
    )

    t0 = datetime.now() - timedelta(seconds=6.0)
    registry.register_process_start(
        pid=9001, ppid=1, image_file_name="suspicious.exe", timestamp=t0
    )
    registry.add_event(
        9001,
        {
            "Timestamp": t0.strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "ProcessStart",
            "ProcessID": 9001,
        },
    )

    # In single tick with age=6.0s:
    # 1. Horizon 2.0s is evaluated -> predict returns False -> 2.0 in evaluated_horizons
    # 2. Horizon 5.0s is evaluated -> predict returns True -> Process 9001 is killed!
    # 3. Horizon 10.0s: age (6.0s) has not reached 10.0s, plus process not alive
    assert registry._session_mono is not None
    registry._session_mono -= 6.0
    scheduler._tick()

    proc = registry.get(9001)
    assert proc is not None
    assert 2.0 in proc.evaluated_horizons
    assert 5.0 in proc.evaluated_horizons
    assert 10.0 not in proc.evaluated_horizons
    assert proc.status in (ProcessStatus.KILLED, ProcessStatus.MALICIOUS)

    # Verify audit logs captured both evaluations (benign at 2s, malicious at 5s)
    raw_lines = audit_path.read_text(encoding="utf-8").splitlines()
    records = [json.loads(line) for line in raw_lines if line]
    assert len(records) == 2
    assert records[0]["horizon_s"] == 2.0
    assert records[0]["verdict"] == "BENIGN"
    assert records[1]["horizon_s"] == 5.0
    assert records[1]["verdict"] == "MALICIOUS"


def test_scheduler_tick_passes_process_ttl_to_cleanup(
    tmp_path: Path, dummy_features_json: Path
) -> None:
    """HorizonScheduler._tick() passes process_ttl_s to cleanup_old_processes."""
    mock_registry = MagicMock(spec=ProcessRegistry)
    mock_registry.get_candidate_roots_for_horizon.return_value = []
    adapter = FeaturesAdapter(dummy_features_json)
    inference = MagicMock(spec=InferenceEngine)
    response = MagicMock(spec=ResponseEngine)
    audit = AuditLogger(tmp_path / "audit_ttl.jsonl")

    scheduler = HorizonScheduler(
        registry=mock_registry,
        features_adapter=adapter,
        inference_engine=inference,
        response_engine=response,
        audit_logger=audit,
        horizons=[5.0, 10.0],
        process_ttl_s=123.0,
    )
    mock_registry.set_max_horizon.assert_called_once_with(10.0)

    scheduler._tick()
    mock_registry.cleanup_old_processes.assert_called_once_with(max_age_seconds=123.0)


def test_orchestrator_passes_process_ttl_and_max_horizon(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Orchestrator forwards config.process_ttl_s and max(config.horizons)."""
    import importlib

    from src.orchestrator.config import OrchestratorConfig
    from src.orchestrator.main import Orchestrator

    orch_main = importlib.import_module("src.orchestrator.main")
    dummy_inf = MagicMock(spec=InferenceEngine)
    dummy_inf.model = None
    monkeypatch.setattr(
        orch_main,
        "InferenceEngine",
        MagicMock(return_value=dummy_inf),
    )

    config = OrchestratorConfig(
        horizons=[5.0, 15.0],
        horizon=5.0,
        process_ttl_s=456.0,
        traces_path=tmp_path / "traces.jsonl",
        audit_log_path=tmp_path / "audit.jsonl",
        log_file_path=tmp_path / "orchestrator.log",
        bypass_admin_check=True,
        mock_mode=True,
    )
    orch = Orchestrator(config)
    assert orch.scheduler.process_ttl_s == 456.0
    assert orch.registry._max_horizon_s == 15.0


def test_scheduler_uses_event_time_watermark_when_lagging(
    tmp_path: Path, dummy_features_json: Path
) -> None:
    """When not caught up, scheduler evaluates against latest_event_time."""
    registry = ProcessRegistry()
    adapter = FeaturesAdapter(dummy_features_json)
    inference = MagicMock(spec=InferenceEngine)
    inference.threshold = 0.5
    inference.get_threshold.return_value = 0.5
    inference.predict.return_value = (0.1, False)
    response = MagicMock(spec=ResponseEngine)
    audit_path = tmp_path / "audit_watermark.jsonl"
    audit = AuditLogger(audit_path)

    scheduler = HorizonScheduler(
        registry=registry,
        features_adapter=adapter,
        inference_engine=inference,
        response_engine=response,
        audit_logger=audit,
        horizon=5.0,
        is_caught_up_fn=lambda: False,
    )

    t0 = datetime.now() - timedelta(seconds=20.0)
    registry.register_process_start(1101, 1, "app.exe", t0)
    registry.add_event(
        1101,
        {
            "Timestamp": (t0 + timedelta(seconds=2.0)).strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "FileIOCreate",
            "ProcessID": 1101,
        },
    )

    scheduler._tick()
    assert inference.predict.call_count == 0
    proc = registry.get(1101)
    assert proc is not None
    assert 5.0 not in proc.evaluated_horizons

    # Advance latest_event_time to +5.2s
    registry.add_event(
        1101,
        {
            "Timestamp": (t0 + timedelta(seconds=5.2)).strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "FileIOWrite",
            "ProcessID": 1101,
        },
    )
    scheduler._tick()
    assert inference.predict.call_count == 1
    assert 5.0 in proc.evaluated_horizons
    rec = json.loads(audit_path.read_text(encoding="utf-8").splitlines()[0])
    assert rec["lifetime_s"] == pytest.approx(5.2, abs=0.05)


def test_short_lived_process_not_evaluated_while_lagging(
    tmp_path: Path, dummy_features_json: Path
) -> None:
    """Short-lived process stopped at +2s is not evaluated when lagging."""
    registry = ProcessRegistry()
    adapter = FeaturesAdapter(dummy_features_json)
    inference = MagicMock(spec=InferenceEngine)
    inference.threshold = 0.5
    inference.get_threshold.return_value = 0.5
    inference.predict.return_value = (0.9, True)
    response = MagicMock(spec=ResponseEngine)
    audit = AuditLogger(tmp_path / "audit_short.jsonl")

    scheduler = HorizonScheduler(
        registry=registry,
        features_adapter=adapter,
        inference_engine=inference,
        response_engine=response,
        audit_logger=audit,
        horizon=5.0,
        is_caught_up_fn=lambda: False,
    )

    t0 = datetime.now() - timedelta(seconds=20.0)
    registry.register_process_start(1201, 1, "powershell.exe", t0)
    registry.add_event(
        1201,
        {
            "Timestamp": (t0 + timedelta(seconds=1.0)).strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "FileIOCreate",
            "ProcessID": 1201,
        },
    )
    scheduler._tick()
    assert inference.predict.call_count == 0

    stop_ts = t0 + timedelta(seconds=2.0)
    registry.register_process_stop(1201, stop_ts, exit_code=0)
    registry.add_event(
        1201,
        {
            "Timestamp": stop_ts.strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "ProcessStop",
            "ProcessID": 1201,
        },
    )
    scheduler._tick()
    assert inference.predict.call_count == 0


def test_quiet_process_evaluated_via_wall_clock_at_eof(
    tmp_path: Path, dummy_features_json: Path
) -> None:
    """When caught up at EOF, quiet process is evaluated using datetime.now()."""
    registry = ProcessRegistry()
    adapter = FeaturesAdapter(dummy_features_json)
    inference = MagicMock(spec=InferenceEngine)
    inference.threshold = 0.5
    inference.get_threshold.return_value = 0.5
    inference.predict.return_value = (0.1, False)
    response = MagicMock(spec=ResponseEngine)
    audit = AuditLogger(tmp_path / "audit_eof.jsonl")

    scheduler = HorizonScheduler(
        registry=registry,
        features_adapter=adapter,
        inference_engine=inference,
        response_engine=response,
        audit_logger=audit,
        horizon=5.0,
        is_caught_up_fn=lambda: True,
    )

    t0 = datetime.now() - timedelta(seconds=6.0)
    registry.register_process_start(1301, 1, "idle.exe", t0)
    registry.add_event(
        1301,
        {
            "Timestamp": t0.strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "ProcessStart",
            "ProcessID": 1301,
        },
    )

    # Simulate 6.0s elapsed at quiet EOF in monotonic ETW time
    assert registry._session_mono is not None
    registry._session_mono -= 6.0
    scheduler._tick()
    assert inference.predict.call_count == 1
    proc = registry.get(1301)
    assert proc is not None
    assert 5.0 in proc.evaluated_horizons


def test_scheduler_immune_to_wall_clock_jumps(
    tmp_path: Path, dummy_features_json: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """+10s and -10s time.time() jumps must not skew horizon evaluation or jitter."""
    import src.orchestrator.registry as reg_mod

    fake_mono = 1000.0
    fake_wall = 1_700_000_000.0
    monkeypatch.setattr(reg_mod.time, "monotonic", lambda: fake_mono)
    monkeypatch.setattr(reg_mod.time, "time", lambda: fake_wall)

    registry = ProcessRegistry()
    adapter = FeaturesAdapter(dummy_features_json)
    inference = MagicMock(spec=InferenceEngine)
    inference.threshold = 0.5
    inference.get_threshold.return_value = 0.5
    inference.predict.return_value = (0.1, False)
    response = MagicMock(spec=ResponseEngine)
    audit_path = tmp_path / "audit_jump.jsonl"
    audit = AuditLogger(audit_path)

    scheduler = HorizonScheduler(
        registry=registry,
        features_adapter=adapter,
        inference_engine=inference,
        response_engine=response,
        audit_logger=audit,
        horizon=5.0,
        is_caught_up_fn=lambda: True,
    )

    t0 = datetime.fromtimestamp(fake_wall)
    registry.register_process_start(1401, 1, "app.exe", t0)
    registry.add_event(
        1401,
        {
            "Timestamp": t0.strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "ProcessStart",
            "ProcessID": 1401,
        },
    )

    # Wall clock jumps +10s forward, while only 2.0s monotonic elapsed
    fake_wall += 10.0
    fake_mono += 2.0
    scheduler._tick()
    assert inference.predict.call_count == 0

    # Wall clock jumps -20s backward (-10s from t0), while monotonic reaches +5.15s
    fake_wall -= 20.0
    fake_mono += 3.15
    scheduler._tick()
    assert inference.predict.call_count == 1
    proc = registry.get(1401)
    assert proc is not None
    assert 5.0 in proc.evaluated_horizons

    rec = json.loads(audit_path.read_text(encoding="utf-8").splitlines()[0])
    assert rec["lifetime_s"] == pytest.approx(5.15, abs=0.05)
    assert rec["timings_ms"]["scheduling_jitter_ms"] == pytest.approx(150.0, abs=50.0)
