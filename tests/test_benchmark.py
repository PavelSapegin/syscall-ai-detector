"""Performance micro-benchmarks for syscall-ai-detector using pytest-benchmark."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from src.orchestrator.features_adapter import FeaturesAdapter
from src.orchestrator.inference import InferenceEngine
from src.orchestrator.registry import ProcessRegistry


def _generate_synthetic_events(
    count: int, base_time: datetime, pid: int = 1000
) -> list[dict[str, Any]]:
    """Generate realistic synthetic syscall events for micro-benchmarking."""
    events: list[dict[str, Any]] = [
        {
            "Timestamp": (base_time).strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "ProcessStart",
            "ProcessID": pid,
            "ParentProcessID": 500,
            "ImageFileName": "powershell.exe",
        }
    ]
    event_types: list[tuple[str, dict[str, Any]]] = [
        ("FileIOCreate", {"FileName": "C:\\Windows\\Temp\\file_{i}.tmp"}),
        (
            "FileIOWrite",
            {"FileName": "C:\\Windows\\Temp\\file_{i}.tmp", "IoSize": 4096},
        ),
        (
            "RegistryCreate",
            {"KeyName": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"},
        ),
        (
            "RegistrySetValue",
            {
                "KeyName": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                "ValueName": "Test",
            },
        ),
        (
            "FileIOCreate",
            {"FileName": "C:\\Users\\Admin\\AppData\\Local\\Temp\\drop_{i}.exe"},
        ),
    ]

    for i in range(1, count):
        etype, extra = event_types[i % len(event_types)]
        event_dict: dict[str, Any] = {
            "Timestamp": (base_time + timedelta(milliseconds=i * 10)).strftime(
                "%Y-%m-%d %H:%M:%S.%f"
            ),
            "EventType": etype,
            "ProcessID": pid,
        }
        for k, v in extra.items():
            if isinstance(v, str):
                event_dict[k] = v.format(i=i)
            else:
                event_dict[k] = v
        events.append(event_dict)

    return events


@pytest.fixture(scope="module")
def benchmark_json_lines() -> list[str]:
    """Pre-serialized JSON strings for JSON parsing benchmarks."""
    now = datetime(2026, 11, 4, 12, 0, 0)
    events = _generate_synthetic_events(200, now)
    return [json.dumps(ev) for ev in events]


@pytest.fixture(scope="module")
def benchmark_adapter(repo_root: Path) -> FeaturesAdapter:
    ref_path = repo_root / "out" / "models" / "reference_features_horizon_5s.json"
    if not ref_path.exists():
        ref_path = repo_root / "tests" / "fixtures" / "dummy_reference_features.json"
        ref_path.parent.mkdir(parents=True, exist_ok=True)
        if not ref_path.exists():
            from tests.conftest import REFERENCE_90_FEATURES

            ref_path.write_text(json.dumps(REFERENCE_90_FEATURES), encoding="utf-8")
    return FeaturesAdapter(ref_path)


@pytest.fixture(scope="module")
def benchmark_inference(repo_root: Path) -> InferenceEngine:
    model_path = repo_root / "out" / "models" / "xgboost_horizon_5s.json"
    metrics_path = repo_root / "out" / "models" / "metrics_horizon_5s.json"
    if model_path.exists():
        return InferenceEngine(model_path=model_path, metrics_path=metrics_path)

    import numpy as np
    import xgboost as xgb
    from tests.conftest import REFERENCE_90_FEATURES

    dummy_model_path = repo_root / "tests" / "fixtures" / "dummy_model_5s.json"
    dummy_model_path.parent.mkdir(parents=True, exist_ok=True)
    if not dummy_model_path.exists():
        clf = xgb.XGBClassifier(n_estimators=1, max_depth=1)
        clf.fit(np.zeros((2, len(REFERENCE_90_FEATURES))), np.array([0, 1]))
        clf.save_model(dummy_model_path)
    return InferenceEngine(model_path=dummy_model_path, custom_threshold=0.5)


def test_benchmark_json_parsing(
    benchmark: Any, benchmark_json_lines: list[str]
) -> None:
    """Benchmark parsing speed of raw JSONL strings."""

    def parse_batch() -> list[dict[str, Any]]:
        return [json.loads(line) for line in benchmark_json_lines]

    result = benchmark(parse_batch)
    assert len(result) == len(benchmark_json_lines)


def test_benchmark_registry_add_event(benchmark: Any) -> None:
    """Benchmark adding events into ProcessRegistry."""
    now = datetime(2026, 11, 4, 12, 0, 0)
    events = _generate_synthetic_events(100, now)

    def run_registry_add() -> ProcessRegistry:
        reg = ProcessRegistry()
        for ev in events:
            reg.add_event(ev["ProcessID"], ev)
        return reg

    registry = benchmark(run_registry_add)
    assert registry.get(1000) is not None


def test_benchmark_registry_hunt_tree(benchmark: Any) -> None:
    """Benchmark process tree hunting across multiple generations."""
    reg = ProcessRegistry()
    now = datetime(2026, 11, 4, 12, 0, 0)

    # Root -> 2 children -> 4 grandchildren
    reg.register_process_start(100, 1, "root.exe", now)
    reg.register_process_start(101, 100, "child1.exe", now)
    reg.register_process_start(102, 100, "child2.exe", now)
    reg.register_process_start(103, 101, "grand1.exe", now)
    reg.register_process_start(104, 101, "grand2.exe", now)
    reg.register_process_start(105, 102, "grand3.exe", now)
    reg.register_process_start(106, 102, "grand4.exe", now)

    def do_hunt() -> tuple[set[int], list[dict[str, Any]]]:
        return reg.hunt_process_tree(100)

    pids, _ = benchmark(do_hunt)
    assert len(pids) == 7


def test_benchmark_features_adapter_50_events(
    benchmark: Any, benchmark_adapter: FeaturesAdapter
) -> None:
    """Benchmark extracting 90 features on 50 events (approx. 5s window)."""
    now = datetime(2026, 11, 4, 12, 0, 0)
    events = _generate_synthetic_events(50, now)

    def extract_matrix() -> tuple[Any, dict[str, Any]]:
        return benchmark_adapter.build_feature_matrix(events, now, 5.0)

    dmatrix, raw = benchmark(extract_matrix)
    assert dmatrix.num_row() == 1
    assert "n_events" in raw


def test_benchmark_features_adapter_500_events(
    benchmark: Any, benchmark_adapter: FeaturesAdapter
) -> None:
    """Benchmark extracting 90 features on 500 events (approx. 30s heavy window)."""
    now = datetime(2026, 11, 4, 12, 0, 0)
    events = _generate_synthetic_events(500, now)

    def extract_matrix() -> tuple[Any, dict[str, Any]]:
        return benchmark_adapter.build_feature_matrix(events, now, 30.0)

    dmatrix, raw = benchmark(extract_matrix)
    assert dmatrix.num_row() == 1
    assert raw["n_events"] == 500


def test_benchmark_inference_xgboost(
    benchmark: Any,
    benchmark_adapter: FeaturesAdapter,
    benchmark_inference: InferenceEngine,
) -> None:
    """Benchmark raw XGBoost prediction latency per process."""
    now = datetime(2026, 11, 4, 12, 0, 0)
    events = _generate_synthetic_events(50, now)
    raw_names = benchmark_inference.model.feature_names
    feature_names = list(raw_names) if raw_names else None
    dmatrix, _ = benchmark_adapter.build_feature_matrix(
        events, now, 5.0, feature_names=feature_names
    )

    def run_predict() -> tuple[float, bool]:
        return benchmark_inference.predict(dmatrix, horizon=5.0)

    prob, is_mal = benchmark(run_predict)
    assert 0.0 <= prob <= 1.0
    assert isinstance(is_mal, bool)


def test_benchmark_e2e_single_process_tick(
    benchmark: Any,
    benchmark_adapter: FeaturesAdapter,
    benchmark_inference: InferenceEngine,
) -> None:
    """Benchmark end-to-end single process evaluation cycle."""
    now = datetime(2026, 11, 4, 12, 0, 0)
    events = _generate_synthetic_events(60, now)
    raw_names = benchmark_inference.model.feature_names
    feature_names = list(raw_names) if raw_names else None

    def full_tick() -> tuple[float, bool]:
        reg = ProcessRegistry()
        for ev in events:
            pid = ev["ProcessID"]
            if ev.get("EventType") == "ProcessStart":
                reg.register_process_start(
                    pid, ev.get("ParentProcessID", 0), ev.get("ImageFileName", ""), now
                )
            reg.add_event(pid, ev)
        _, subtree_events = reg.hunt_process_tree(1000)
        proc = reg.get(1000)
        assert proc is not None and proc.start_time is not None
        dmatrix, _ = benchmark_adapter.build_feature_matrix(
            subtree_events, proc.start_time, 5.0, feature_names=feature_names
        )
        return benchmark_inference.predict(dmatrix, horizon=5.0)

    prob, _ = benchmark(full_tick)
    assert 0.0 <= prob <= 1.0
