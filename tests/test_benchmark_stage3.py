from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import pytest
import xgboost as xgb
from benchmarks.diagnose_shap import collect_pid_events, explain_dmatrix
from benchmarks.generate_report import main as generate_report_main
from benchmarks.profiler import CSV_COLUMNS
from benchmarks.reporting.charts import generate_all_charts
from benchmarks.reporting.markdown_builder import (
    build_markdown_report,
    write_summary_json,
)
from benchmarks.reporting.metrics import analyze_run, compute_stats


def _write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for row in rows:
            full = dict.fromkeys(CSV_COLUMNS, "")
            full.update(row)
            writer.writerow(full)


def _make_full_synthetic_run(run_dir: Path) -> None:
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "env_info.json").write_text(
        json.dumps(
            {
                "os": "Windows-10-10.0.19045",
                "python": "3.12.4",
                "logical_cpu_count": 4,
                "physical_cpu_count": 2,
                "ram_total_mb": 8192.0,
                "timezone": "UTC",
                "utc_offset_sec": 0,
                "git_commit": "abc1234",
                "thresholds": {"5s": 0.4293, "10s": 0.6071, "30s": 0.7939},
                "cli_args": {"runs": 3, "warmup_runs": 1},
            }
        ),
        encoding="utf-8",
    )

    # Baseline idle + macro
    _write_csv(
        run_dir / "baseline" / "idle_metrics.csv",
        [
            {
                "elapsed_s": 0.0,
                "sys_cpu_pct": 5.0,
                "sys_ram_used_mb": 3000.0,
                "sys_disk_write_mb_s": 0.1,
            },
            {
                "elapsed_s": 1.0,
                "sys_cpu_pct": 6.0,
                "sys_ram_used_mb": 3010.0,
                "sys_disk_write_mb_s": 0.2,
            },
        ],
    )
    (run_dir / "baseline" / "macro_workload.json").write_text(
        json.dumps(
            [
                {"run_index": 0, "is_warmup": True, "duration_sec": 99.0},
                {"run_index": 0, "is_warmup": False, "duration_sec": 10.0},
                {"run_index": 1, "is_warmup": False, "duration_sec": 10.0},
            ]
        ),
        encoding="utf-8",
    )

    # Overhead idle + macro + traces_stats + audit
    _write_csv(
        run_dir / "overhead" / "idle_metrics.csv",
        [
            {
                "elapsed_s": 0.0,
                "sys_cpu_pct": 7.0,
                "sys_ram_used_mb": 3120.0,
                "sys_disk_write_mb_s": 0.3,
                "mon_cpu_pct_norm": 1.0,
                "mon_ram_rss_mb": 40.0,
                "mon_io_write_mb_s": 0.2,
                "orch_cpu_pct_norm": 0.5,
                "orch_ram_rss_mb": 80.0,
                "orch_io_write_mb_s": 0.05,
            },
            {
                "elapsed_s": 1.0,
                "sys_cpu_pct": 8.0,
                "sys_ram_used_mb": 3130.0,
                "sys_disk_write_mb_s": 0.4,
                "mon_cpu_pct_norm": 1.2,
                "mon_ram_rss_mb": 42.0,
                "mon_io_write_mb_s": 0.3,
                "orch_cpu_pct_norm": 0.6,
                "orch_ram_rss_mb": 82.0,
                "orch_io_write_mb_s": 0.05,
            },
        ],
    )
    (run_dir / "overhead" / "macro_workload.json").write_text(
        json.dumps(
            [
                {"run_index": 0, "is_warmup": True, "duration_sec": 88.0},
                {"run_index": 0, "is_warmup": False, "duration_sec": 11.0},
                {"run_index": 1, "is_warmup": False, "duration_sec": 11.0},
            ]
        ),
        encoding="utf-8",
    )
    (run_dir / "overhead" / "traces_stats.json").write_text(
        json.dumps(
            {
                "size_bytes": 1048576,
                "size_mb": 1.0,
                "line_count": 2000,
                "avg_write_mb_min": 2.5,
                "avg_eps": 100.0,
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "overhead" / "audit.jsonl").write_text(
        json.dumps(
            {
                "target_pid": 1001,
                "image_name": "7z.exe",
                "horizon_s": 5.0,
                "probability": 0.1,
                "threshold": 0.4293,
                "verdict": "BENIGN",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    # Scenarios metrics (RAM stability over 2 minutes: +6 MB/min for orch)
    _write_csv(
        run_dir / "scenarios" / "attacks_metrics.csv",
        [
            {
                "elapsed_s": 0.0,
                "orch_ram_rss_mb": 100.0,
                "mon_ram_rss_mb": 40.0,
            },
            {
                "elapsed_s": 60.0,
                "orch_ram_rss_mb": 106.0,
                "mon_ram_rss_mb": 41.0,
            },
            {
                "elapsed_s": 120.0,
                "orch_ram_rss_mb": 112.0,
                "mon_ram_rss_mb": 42.0,
            },
        ],
    )

    def _run_entry(
        sid: str,
        category: str,
        expected_h: float | None,
        run_idx: int,
        is_warmup: bool,
        ttn: float,
        verdict: str | None,
        horizon_s: float | None = None,
        impact: dict[str, Any] | None = None,
        surviving: list[int] | None = None,
    ) -> dict[str, Any]:
        audit_recs = []
        if verdict is not None and horizon_s is not None:
            audit_recs.append(
                {
                    "target_pid": 5000 + run_idx,
                    "horizon_s": horizon_s,
                    "probability": 0.91 if verdict == "MALICIOUS" else 0.05,
                    "threshold": 0.4293,
                    "verdict": verdict,
                    "failed_pids": [],
                    "top_signals": {"n_events": 120},
                    "timings_ms": {
                        "scheduling_jitter_ms": 200.0,
                        "hunt_ms": 1.0,
                        "features_ms": 2.0,
                        "inference_ms": 1.0,
                        "kill_ms": 50.0,
                        "total_eval_ms": 54.0,
                    },
                }
            )
        return {
            "run_index": run_idx,
            "is_warmup": is_warmup,
            "external_ttn_sec": ttn,
            "all_pids_observed": [5000 + run_idx],
            "surviving_pids_after_end": surviving or [],
            "matched_audit_records": audit_recs,
            "scenario_result": {
                "scenario_id": sid,
                "name": sid,
                "category": category,
                "mitre_techniques": ["T1486"] if category == "malware" else [],
                "expected_horizon": expected_h,
                "duration_sec": ttn,
                "root_pid": 5000 + run_idx,
                "spawned_pids": [],
                "terminated_externally": verdict == "MALICIOUS",
                "surviving_pids_after_end": surviving or [],
                "impact_metrics": impact or {},
            },
        }

    runs_raw = [
        _run_entry(
            "S1_dropper_persistence",
            "malware",
            5.0,
            0,
            True,
            5.5,
            "MALICIOUS",
            5.0,
            {"dropped_files_count": 3},
        ),
        _run_entry(
            "S1_dropper_persistence",
            "malware",
            5.0,
            1,
            False,
            5.4,
            "MALICIOUS",
            5.0,
            {"dropped_files_count": 4},
        ),
        _run_entry(
            "S4_ransomware_sim",
            "malware",
            5.0,
            0,
            False,
            5.6,
            "MALICIOUS",
            5.0,
            {
                "files_total": 500,
                "files_encrypted": 100,
                "files_saved": 400,
                "saved_ratio_pct": 80.0,
            },
        ),
        _run_entry(
            "S7_slow_and_low_boundary",
            "boundary",
            None,
            0,
            False,
            34.0,
            None,
            None,
            {"sleep_sec": 34.0},
        ),
        _run_entry(
            "B1_benign_archive_build",
            "benign",
            None,
            0,
            False,
            8.0,
            "BENIGN",
            5.0,
            {"files_processed": 200},
        ),
    ]
    (run_dir / "scenarios" / "runs_raw.json").write_text(
        json.dumps(runs_raw), encoding="utf-8"
    )


def test_metrics_warmup_slowdown_deltas_and_ram_trend(tmp_path: Path) -> None:
    run_dir = tmp_path / "run_20261126_120000"
    _make_full_synthetic_run(run_dir)

    summary = analyze_run(run_dir)
    assert summary["warmups_discarded"]["baseline_macro"] == 1
    assert summary["warmups_discarded"]["overhead_macro"] == 1
    assert summary["warmups_discarded"]["scenarios"] == 1
    assert summary["warmups_discarded"]["total"] == 3

    macro = summary["system_overhead"]["macro_workload"]
    assert macro["baseline_durations"]["p50"] == pytest.approx(10.0)
    assert macro["overhead_durations"]["p50"] == pytest.approx(11.0)
    assert macro["slowdown_p50_pct"] == pytest.approx(10.0)

    delta_p50 = summary["system_overhead"]["idle"]["delta_p50"]
    assert delta_p50["sys_cpu_pct"] == pytest.approx(2.0)
    assert delta_p50["sys_ram_used_mb"] == pytest.approx(120.0)

    ram_orch = summary["scenarios"]["ram_stability"]["orchestrator"]
    assert ram_orch["delta_mb"] == pytest.approx(12.0)
    assert ram_orch["trend_mb_per_min"] == pytest.approx(6.0)


def test_latency_and_scenario_stats_and_no_anomalies(tmp_path: Path) -> None:
    run_dir = tmp_path / "run_20261126_120001"
    _make_full_synthetic_run(run_dir)

    summary = analyze_run(run_dir)
    lb = summary["scenarios"]["latency_breakdown"]
    assert lb["available"] is True
    assert lb["n_detections"] == 2
    assert lb["scheduling_jitter_ms"]["p50"] == pytest.approx(200.0)
    assert lb["overhead_over_horizon_ms"]["min"] == pytest.approx(400.0)
    assert lb["overhead_over_horizon_ms"]["max"] == pytest.approx(600.0)
    assert lb["overhead_over_horizon_ms"]["p50"] == pytest.approx(500.0)

    s4 = next(
        s
        for s in summary["scenarios"]["scenarios"]
        if s["scenario_id"] == "S4_ransomware_sim"
    )
    assert s4["ttn_sec"]["min"] == pytest.approx(5.6)
    assert s4["ttn_sec"]["p50"] == pytest.approx(5.6)
    assert s4["ttn_sec"]["max"] == pytest.approx(5.6)
    assert summary["anomalies"] == []


def test_anomalies_detection_and_incomplete_run(tmp_path: Path) -> None:
    run_dir = tmp_path / "run_incomplete"
    (run_dir / "scenarios").mkdir(parents=True)
    # Missing baseline/ and overhead/, plus FN, FP, surviving PID, horizon mismatch
    runs_raw = [
        {
            "run_index": 0,
            "is_warmup": False,
            "external_ttn_sec": 12.0,
            "all_pids_observed": [101],
            "surviving_pids_after_end": [],
            "matched_audit_records": [],
            "scenario_result": {
                "scenario_id": "S1_dropper_persistence",
                "category": "malware",
                "expected_horizon": 5.0,
                "duration_sec": 12.0,
                "root_pid": 101,
                "spawned_pids": [],
                "terminated_externally": False,
                "surviving_pids_after_end": [],
                "impact_metrics": {},
            },
        },
        {
            "run_index": 1,
            "is_warmup": False,
            "external_ttn_sec": 10.5,
            "all_pids_observed": [102],
            "surviving_pids_after_end": [103],
            "matched_audit_records": [
                {
                    "target_pid": 102,
                    "horizon_s": 10.0,
                    "probability": 0.9,
                    "threshold": 0.6,
                    "verdict": "MALICIOUS",
                    "failed_pids": [103],
                }
            ],
            "scenario_result": {
                "scenario_id": "S1_dropper_persistence",
                "category": "malware",
                "expected_horizon": 5.0,
                "duration_sec": 10.5,
                "root_pid": 102,
                "spawned_pids": [103],
                "terminated_externally": True,
                "surviving_pids_after_end": [103],
                "impact_metrics": {},
            },
        },
        {
            "run_index": 0,
            "is_warmup": False,
            "external_ttn_sec": 5.2,
            "all_pids_observed": [201],
            "surviving_pids_after_end": [],
            "matched_audit_records": [
                {
                    "target_pid": 201,
                    "horizon_s": 5.0,
                    "probability": 0.8,
                    "threshold": 0.43,
                    "verdict": "MALICIOUS",
                    "failed_pids": [],
                }
            ],
            "scenario_result": {
                "scenario_id": "B1_benign_archive_build",
                "category": "benign",
                "expected_horizon": None,
                "duration_sec": 5.2,
                "root_pid": 201,
                "spawned_pids": [],
                "terminated_externally": True,
                "surviving_pids_after_end": [],
                "impact_metrics": {},
            },
        },
    ]
    (run_dir / "scenarios" / "runs_raw.json").write_text(
        json.dumps(runs_raw), encoding="utf-8"
    )

    summary = analyze_run(run_dir)
    assert summary["system_overhead"]["available"] is False
    types = {a["anomaly_type"] for a in summary["anomalies"]}
    assert {
        "false_negative",
        "horizon_mismatch",
        "incomplete_termination",
        "false_positive_benign",
    }.issubset(types)


def test_charts_markdown_summary_and_cli(tmp_path: Path) -> None:
    run_dir = tmp_path / "run_20261126_120002"
    _make_full_synthetic_run(run_dir)

    summary = analyze_run(run_dir)
    charts = generate_all_charts(summary, run_dir)
    assert set(charts.keys()) == {
        "overhead_comparison",
        "latency_breakdown",
        "ram_stability",
        "scenarios_ttn_and_damage",
    }
    for rel in charts.values():
        chart_file = run_dir / rel
        assert chart_file.exists()
        assert chart_file.stat().st_size > 1000

    summary_path = write_summary_json(summary, run_dir / "summary.json")
    raw_json = summary_path.read_text(encoding="utf-8")
    assert "NaN" not in raw_json
    assert "Infinity" not in raw_json

    report_path = build_markdown_report(
        summary, charts, run_dir / "system_benchmark_report.md"
    )
    md = report_path.read_text(encoding="utf-8")
    for section in (
        "## 1. Паспорт тестового стенда",
        "## 2. Накладные расходы и влияние на ОС",
        "## 3. Разбивка задержки детекции и реагирования",
        "## 4. Матрица проверки сценариев MITRE ATT&CK",
        "## 5. Разбор аномалий",
    ):
        assert section in md
    assert "Границы применимости" not in md
    assert "Инженерный вывод" not in md

    # CLI with --no-charts into separate output_dir
    out_cli = tmp_path / "cli_out"
    rc = generate_report_main(
        [str(run_dir), "--output-dir", str(out_cli), "--no-charts"]
    )
    assert rc == 0
    assert (out_cli / "summary.json").exists()
    assert (out_cli / "system_benchmark_report.md").exists()
    assert not (out_cli / "charts").exists()


def test_orphan_child_spawn_offset_in_latency(tmp_path: Path) -> None:
    run_dir = tmp_path / "run_orphan"
    (run_dir / "scenarios").mkdir(parents=True)
    (run_dir / "env_info.json").write_text(
        json.dumps({"utc_offset_sec": 0}), encoding="utf-8"
    )
    runs_raw = [
        {
            "run_index": 0,
            "is_warmup": False,
            "external_ttn_sec": 11.20,
            "t_start_utc": "2026-11-27T00:00:00.000Z",
            "all_pids_observed": [100, 200],
            "surviving_pids_after_end": [],
            "matched_audit_records": [
                {
                    "timestamp": "2026-11-27T00:00:11.200000",
                    "target_pid": 200,
                    "horizon_s": 10.0,
                    "lifetime_s": 10.15,
                    "probability": 0.7,
                    "threshold": 0.6,
                    "verdict": "MALICIOUS",
                    "failed_pids": [],
                    "timings_ms": {
                        "scheduling_jitter_ms": 150.0,
                        "hunt_ms": 2.0,
                        "features_ms": 3.0,
                        "inference_ms": 1.0,
                        "kill_ms": 44.0,
                        "total_eval_ms": 50.0,
                    },
                }
            ],
            "scenario_result": {
                "scenario_id": "S6_orphan_tree",
                "category": "malware",
                "expected_horizon": 5.0,
                "duration_sec": 11.20,
                "root_pid": 100,
                "spawned_pids": [200],
                "terminated_externally": True,
                "surviving_pids_after_end": [],
                "impact_metrics": {},
            },
        }
    ]
    (run_dir / "scenarios" / "runs_raw.json").write_text(
        json.dumps(runs_raw), encoding="utf-8"
    )
    summary = analyze_run(run_dir)
    lb = summary["scenarios"]["latency_breakdown"]
    assert lb["external_ttn_sec"]["p50"] == pytest.approx(11.20)
    assert lb["overhead_over_horizon_ms"]["p50"] == pytest.approx(200.0)


def test_diagnose_shap_on_mini_xgboost(tmp_path: Path) -> None:
    feat_names = ["n_events", "n_reg_persistence"]
    x_df = pd.DataFrame(
        [[10.0, 0.0], [15.0, 0.0], [500.0, 3.0], [600.0, 4.0]],
        columns=feat_names,
    )
    y = np.array([0, 0, 1, 1])
    dtrain = xgb.DMatrix(x_df, label=y, feature_names=feat_names)
    booster = xgb.train(
        {"max_depth": 2, "objective": "binary:logistic", "eval_metric": "logloss"},
        dtrain,
        num_boost_round=5,
    )

    sample_df = pd.DataFrame([[550.0, 3.0]], columns=feat_names)
    dsample = xgb.DMatrix(sample_df, feature_names=feat_names)
    res = explain_dmatrix(
        booster, dsample, feat_names, {"n_events": 550.0, "n_reg_persistence": 3.0}
    )
    assert 0.0 <= res["probability"] <= 1.0
    assert isinstance(res["base_value"], float)

    traces = tmp_path / "traces.jsonl"
    traces.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "Timestamp": "2026-11-27T00:00:00.000Z",
                        "EventType": "ProcessStart",
                        "ProcessID": 10,
                        "ParentProcessID": 1,
                        "ImageFileName": "root.exe",
                    }
                ),
                json.dumps(
                    {
                        "Timestamp": "2026-11-27T00:00:01.000Z",
                        "EventType": "ProcessStart",
                        "ProcessID": 20,
                        "ParentProcessID": 10,
                        "ImageFileName": "child.exe",
                    }
                ),
            ]
        ),
        encoding="utf-8",
    )
    events, _, tree = collect_pid_events(traces, 10, include_descendants=True)
    assert len(events) == 2
    assert tree == {10, 20}


def test_partial_tree_containment_and_zero_overhead_audit(tmp_path: Path) -> None:
    run_dir = tmp_path / "run_partial"
    (run_dir / "overhead").mkdir(parents=True)
    (run_dir / "scenarios").mkdir(parents=True)
    (run_dir / "env_info.json").write_text(
        json.dumps({"utc_offset_sec": 0}), encoding="utf-8"
    )
    (run_dir / "overhead" / "macro_workload.json").write_text(
        json.dumps([{"run_index": 0, "is_warmup": False, "duration_sec": 6.0}]),
        encoding="utf-8",
    )
    (run_dir / "overhead" / "audit.jsonl").write_text("", encoding="utf-8")

    runs_raw = [
        {
            "run_index": 0,
            "is_warmup": False,
            "external_ttn_sec": 11.2,
            "t_start_utc": "2026-11-27T00:00:00.000Z",
            "all_pids_observed": [100, 200],
            "surviving_pids_after_end": [],
            "matched_audit_records": [
                {
                    "timestamp": "2026-11-27T00:00:05.200000",
                    "target_pid": 100,
                    "horizon_s": 5.0,
                    "lifetime_s": 5.1,
                    "probability": 0.9,
                    "threshold": 0.43,
                    "verdict": "MALICIOUS",
                    "failed_pids": [],
                    "timings_ms": {
                        "scheduling_jitter_ms": 100.0,
                        "hunt_ms": 2.0,
                        "features_ms": 3.0,
                        "inference_ms": 1.0,
                        "kill_ms": 44.0,
                        "total_eval_ms": 50.0,
                    },
                },
                {
                    "timestamp": "2026-11-27T00:00:10.500000",
                    "target_pid": 200,
                    "horizon_s": 5.0,
                    "lifetime_s": 5.1,
                    "probability": 0.05,
                    "threshold": 0.43,
                    "verdict": "BENIGN",
                    "failed_pids": [],
                },
            ],
            "scenario_result": {
                "scenario_id": "S6_orphan_tree",
                "category": "malware",
                "expected_horizon": 5.0,
                "duration_sec": 11.2,
                "root_pid": 100,
                "spawned_pids": [200],
                "terminated_externally": True,
                "surviving_pids_after_end": [],
                "impact_metrics": {},
            },
        }
    ]
    (run_dir / "scenarios" / "runs_raw.json").write_text(
        json.dumps(runs_raw), encoding="utf-8"
    )
    summary = analyze_run(run_dir)
    lb = summary["scenarios"]["latency_breakdown"]
    assert lb["partial_containment_excluded_runs"] == 1
    assert lb["external_kill_tail_ms"]["n"] == 0
    assert any(
        a["anomaly_type"] == "partial_tree_containment" for a in summary["anomalies"]
    )

    report_path = build_markdown_report(
        summary, {}, run_dir / "system_benchmark_report.md"
    )
    md = report_path.read_text(encoding="utf-8")
    assert "данные аудита отсутствуют" in md

    # Also verify available=True with total_evaluations=0
    summary["system_overhead"]["audit"] = {"available": True, "total_evaluations": 0}
    report_path2 = build_markdown_report(
        summary, {}, run_dir / "system_benchmark_report_zero.md"
    )
    md2 = report_path2.read_text(encoding="utf-8")
    assert "всего оценок=0 (ни один процесс не достиг первого горизонта)" in md2


def test_compute_stats_ddof1_and_markdown_std_formatting(tmp_path: Path) -> None:
    empty_st = compute_stats([])
    assert empty_st["n"] == 0
    assert empty_st["std"] is None

    single_st = compute_stats([10.0])
    assert single_st["n"] == 1
    assert single_st["std"] is None

    multi_st = compute_stats([2.0, 4.0, 4.0, 4.0, 5.0, 5.0, 7.0, 9.0])
    assert multi_st["n"] == 8
    assert multi_st["mean"] == pytest.approx(5.0)
    # Sample std (ddof=1) = sqrt(32 / 7) ~= 2.1380899
    assert multi_st["std"] == pytest.approx(
        float(np.std([2, 4, 4, 4, 5, 5, 7, 9], ddof=1))
    )

    summary: dict[str, Any] = {
        "run_name": "run_test",
        "warmups_discarded": {"total": 0},
        "env_info": {},
        "thresholds": {},
        "system_overhead": {
            "available": True,
            "idle": {"available": False},
            "macro_workload": {
                "available": True,
                "baseline_durations": compute_stats([15.0, 15.2]),
                "overhead_durations": compute_stats([15.5, 15.7]),
                "slowdown_p50_pct": 3.3,
                "slowdown_mean_pct": 3.3,
            },
            "audit": {"available": False},
        },
        "scenarios": {
            "available": True,
            "latency_breakdown": {
                "available": True,
                "n_detections": 2,
                "scheduling_jitter_ms": compute_stats([80.0, 100.0]),
                "hunt_ms": compute_stats([18.0, 20.0]),
                "features_ms": compute_stats([24.0, 26.0]),
                "inference_ms": compute_stats([0.5, 0.7]),
                "kill_ms": compute_stats([50.0, 54.0]),
                "total_eval_ms": compute_stats([92.5, 100.7]),
                "external_ttn_sec": compute_stats([5.2, 10.2]),
                "overhead_over_horizon_ms": compute_stats([210.0, 230.0]),
                "external_kill_tail_ms": compute_stats([30.0, 40.0]),
            },
            "scenarios": [
                {
                    "scenario_id": "S4_ransomware_sim",
                    "category": "malware",
                    "mitre_techniques": ["T1486"],
                    "expected_horizon": 5.0,
                    "horizon_distribution": {"5s": 2},
                    "total_runs": 2,
                    "blocked_runs": 2,
                    "rate_pct": 100.0,
                    "ttn_sec": compute_stats([5.2, 5.4]),
                    "clean_tree_runs": 2,
                    "clean_tree_pct": 100.0,
                    "impact_metrics": {
                        "saved_ratio_pct": compute_stats([56.0, 58.0]),
                        "files_encrypted": compute_stats([220.0, 210.0]),
                        "files_saved": compute_stats([280.0, 290.0]),
                    },
                }
            ],
        },
        "anomalies": [],
    }
    report_path = build_markdown_report(summary, {}, tmp_path / "report.md")
    md = report_path.read_text(encoding="utf-8")
    assert (
        "| Фаза | N | Min | Медиана (p50) | Среднее | СКО (std) | Max | Замедление |"
        in md
    )
    assert "| Этап | p50 (медиана) | p95 | Mean | СКО (std) | Max |" in md
    assert "| External TTN (с) | 7.700 | 9.950 | 7.700 | — | 10.200 |" in md
    assert "TTN mean ± std (с)" in md
    assert "5.30 ± 0.14" in md
    assert "saved=57.0 ± 1.4%" in md
