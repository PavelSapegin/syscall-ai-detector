"""Data loading and statistical aggregation for Stage 3 benchmark reports."""

from __future__ import annotations

import csv
import json
import math
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import numpy as np


def sanitize_json(value: Any) -> Any:
    """Recursively replace NaN/Infinity floats with None for strict JSON."""
    if isinstance(value, float):
        return None if (math.isnan(value) or math.isinf(value)) else value
    if isinstance(value, dict):
        return {str(k): sanitize_json(v) for k, v in value.items()}
    if isinstance(value, list):
        return [sanitize_json(v) for v in value]
    if isinstance(value, tuple):
        return [sanitize_json(v) for v in value]
    if isinstance(value, (np.floating, np.integer)):
        py_val = value.item()
        if isinstance(py_val, float) and (math.isnan(py_val) or math.isinf(py_val)):
            return None
        return py_val
    return value


def _to_float(value: Any) -> float | None:
    if value is None or value == "":
        return None
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None
    return None if (math.isnan(num) or math.isinf(num)) else num


def _load_json(path: Path) -> Any:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    records: list[dict[str, Any]] = []
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            records.append(item)
    return records


def _load_csv_rows(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    with path.open("r", newline="", encoding="utf-8") as file:
        return list(csv.DictReader(file))


def _extract_column(rows: list[dict[str, str]], column: str) -> list[float]:
    values: list[float] = []
    for row in rows:
        parsed = _to_float(row.get(column))
        if parsed is not None:
            values.append(parsed)
    return values


def compute_stats(values: list[float]) -> dict[str, float | int | None]:
    """Compute min, p50, mean, std (ddof=1), p95, max for a numeric sequence."""
    clean = [v for v in values if not (math.isnan(v) or math.isinf(v))]
    if not clean:
        return {
            "n": 0,
            "min": None,
            "p50": None,
            "mean": None,
            "std": None,
            "p95": None,
            "max": None,
        }
    arr = np.asarray(clean, dtype=float)
    return {
        "n": int(arr.size),
        "min": float(np.min(arr)),
        "p50": float(np.percentile(arr, 50)),
        "mean": float(np.mean(arr)),
        "std": float(np.std(arr, ddof=1)) if arr.size >= 2 else None,
        "p95": float(np.percentile(arr, 95)),
        "max": float(np.max(arr)),
    }


def _compute_ram_stability(
    rows: list[dict[str, str]], column: str
) -> dict[str, float | int | None]:
    points: list[tuple[float, float]] = []
    for row in rows:
        elapsed = _to_float(row.get("elapsed_s"))
        ram = _to_float(row.get(column))
        if elapsed is not None and ram is not None:
            points.append((elapsed, ram))
    if not points:
        return {
            "n": 0,
            "initial_mb": None,
            "final_mb": None,
            "peak_mb": None,
            "delta_mb": None,
            "trend_mb_per_min": None,
            "duration_min": None,
        }
    points.sort(key=lambda item: item[0])
    times_min = np.asarray([(p[0] - points[0][0]) / 60.0 for p in points], dtype=float)
    rams = np.asarray([p[1] for p in points], dtype=float)
    edge = max(1, math.ceil(len(points) * 0.10))
    initial_mb = float(np.median(rams[:edge]))
    final_mb = float(np.median(rams[-edge:]))
    peak_mb = float(np.max(rams))
    delta_mb = final_mb - initial_mb
    duration_min = float(times_min[-1]) if times_min.size > 0 else 0.0
    if times_min.size >= 2 and duration_min > 1e-9:
        slope, _ = np.polyfit(times_min, rams, 1)
        trend = float(slope)
    else:
        trend = 0.0
    return {
        "n": int(rams.size),
        "initial_mb": initial_mb,
        "final_mb": final_mb,
        "peak_mb": peak_mb,
        "delta_mb": delta_mb,
        "trend_mb_per_min": trend,
        "duration_min": duration_min,
    }


@dataclass
class AnomalyRecord:
    """Single anomaly detected during benchmark analysis."""

    source: str
    anomaly_type: str
    scenario_id: str | None
    run_index: int | None
    horizon_s: float | None
    expected_horizon_s: float | None
    probability: float | None
    threshold: float | None
    top_signals: dict[str, Any] = field(default_factory=dict)
    pids: list[int] = field(default_factory=list)
    details: str = ""


def _pick_malicious_audit(
    records: list[dict[str, Any]], root_pid: int | None
) -> dict[str, Any] | None:
    malicious = [r for r in records if r.get("verdict") == "MALICIOUS"]
    if not malicious:
        return None
    if root_pid is not None:
        for rec in malicious:
            if rec.get("target_pid") == root_pid:
                return rec
    return malicious[0]


def _analyze_idle_metrics(
    baseline_rows: list[dict[str, str]],
    overhead_rows: list[dict[str, str]],
) -> dict[str, Any]:
    base_cpu = compute_stats(_extract_column(baseline_rows, "sys_cpu_pct"))
    base_ram = compute_stats(_extract_column(baseline_rows, "sys_ram_used_mb"))
    base_disk = compute_stats(_extract_column(baseline_rows, "sys_disk_write_mb_s"))

    over_cpu = compute_stats(_extract_column(overhead_rows, "sys_cpu_pct"))
    over_ram = compute_stats(_extract_column(overhead_rows, "sys_ram_used_mb"))
    over_disk = compute_stats(_extract_column(overhead_rows, "sys_disk_write_mb_s"))

    mon_cpu = compute_stats(_extract_column(overhead_rows, "mon_cpu_pct_norm"))
    mon_ram = compute_stats(_extract_column(overhead_rows, "mon_ram_rss_mb"))
    mon_io = compute_stats(_extract_column(overhead_rows, "mon_io_write_mb_s"))

    orch_cpu = compute_stats(_extract_column(overhead_rows, "orch_cpu_pct_norm"))
    orch_ram = compute_stats(_extract_column(overhead_rows, "orch_ram_rss_mb"))
    orch_io = compute_stats(_extract_column(overhead_rows, "orch_io_write_mb_s"))

    def _delta(a: dict[str, Any], b: dict[str, Any], stat: str) -> float | None:
        va, vb = a.get(stat), b.get(stat)
        if isinstance(va, (int, float)) and isinstance(vb, (int, float)):
            return float(va - vb)
        return None

    return {
        "baseline": {
            "available": bool(baseline_rows),
            "sys_cpu_pct": base_cpu,
            "sys_ram_used_mb": base_ram,
            "sys_disk_write_mb_s": base_disk,
        },
        "overhead": {
            "available": bool(overhead_rows),
            "sys_cpu_pct": over_cpu,
            "sys_ram_used_mb": over_ram,
            "sys_disk_write_mb_s": over_disk,
            "monitor": {
                "cpu_pct_norm": mon_cpu,
                "ram_rss_mb": mon_ram,
                "io_write_mb_s": mon_io,
            },
            "orchestrator": {
                "cpu_pct_norm": orch_cpu,
                "ram_rss_mb": orch_ram,
                "io_write_mb_s": orch_io,
            },
        },
        "delta_p50": {
            "sys_cpu_pct": _delta(over_cpu, base_cpu, "p50"),
            "sys_ram_used_mb": _delta(over_ram, base_ram, "p50"),
            "sys_disk_write_mb_s": _delta(over_disk, base_disk, "p50"),
        },
        "delta_mean": {
            "sys_cpu_pct": _delta(over_cpu, base_cpu, "mean"),
            "sys_ram_used_mb": _delta(over_ram, base_ram, "mean"),
        },
    }


def _analyze_macro_workload(
    base_raw: Any,
    over_raw: Any,
    base_macro_rows: list[dict[str, str]],
    over_macro_rows: list[dict[str, str]],
) -> tuple[dict[str, Any], int, int]:
    base_list = base_raw if isinstance(base_raw, list) else []
    over_list = over_raw if isinstance(over_raw, list) else []

    base_warmups = sum(
        1 for r in base_list if isinstance(r, dict) and r.get("is_warmup")
    )
    over_warmups = sum(
        1 for r in over_list if isinstance(r, dict) and r.get("is_warmup")
    )

    base_valid = [
        r for r in base_list if isinstance(r, dict) and not r.get("is_warmup", False)
    ]
    over_valid = [
        r for r in over_list if isinstance(r, dict) and not r.get("is_warmup", False)
    ]

    base_dur = [
        d for r in base_valid if (d := _to_float(r.get("duration_sec"))) is not None
    ]
    over_dur = [
        d for r in over_valid if (d := _to_float(r.get("duration_sec"))) is not None
    ]

    base_stats = compute_stats(base_dur)
    over_stats = compute_stats(over_dur)

    def _pct_slowdown(stat_key: str) -> float | None:
        tb = base_stats.get(stat_key)
        ta = over_stats.get(stat_key)
        if isinstance(tb, (int, float)) and isinstance(ta, (int, float)) and tb > 0:
            return float((ta - tb) / tb * 100.0)
        return None

    macro_summary: dict[str, Any] = {
        "available": bool(base_valid or over_valid),
        "baseline_durations": base_stats,
        "overhead_durations": over_stats,
        "slowdown_p50_pct": _pct_slowdown("p50"),
        "slowdown_mean_pct": _pct_slowdown("mean"),
        "baseline_raw_durations": base_dur,
        "overhead_raw_durations": over_dur,
        "overhead_process_resources": {
            "available": bool(over_macro_rows),
            "monitor_cpu_pct_norm": compute_stats(
                _extract_column(over_macro_rows, "mon_cpu_pct_norm")
            ),
            "monitor_ram_rss_mb": compute_stats(
                _extract_column(over_macro_rows, "mon_ram_rss_mb")
            ),
            "orchestrator_cpu_pct_norm": compute_stats(
                _extract_column(over_macro_rows, "orch_cpu_pct_norm")
            ),
            "orchestrator_ram_rss_mb": compute_stats(
                _extract_column(over_macro_rows, "orch_ram_rss_mb")
            ),
        },
        "baseline_process_resources_available": bool(base_macro_rows),
    }
    return macro_summary, base_warmups, over_warmups


def _analyze_overhead_audit(
    audit_records: list[dict[str, Any]],
) -> tuple[dict[str, Any], list[AnomalyRecord]]:
    total = len(audit_records)
    benign = sum(1 for r in audit_records if r.get("verdict") == "BENIGN")
    malicious_records = [r for r in audit_records if r.get("verdict") == "MALICIOUS"]
    anomalies: list[AnomalyRecord] = []
    for rec in malicious_records:
        pids: list[int] = []
        if isinstance(rec.get("target_pid"), int):
            pids.append(int(rec["target_pid"]))
        for child in rec.get("descendant_pids", []):
            if isinstance(child, int):
                pids.append(child)
        anomalies.append(
            AnomalyRecord(
                source="overhead_audit",
                anomaly_type="false_positive_workload",
                scenario_id=None,
                run_index=None,
                horizon_s=_to_float(rec.get("horizon_s")),
                expected_horizon_s=None,
                probability=_to_float(rec.get("probability")),
                threshold=_to_float(rec.get("threshold")),
                top_signals=dict(rec.get("top_signals") or {}),
                pids=pids,
                details=f"FP during MacroWorkload: {rec.get('image_name', 'unknown')}",
            )
        )
    summary = {
        "available": bool(audit_records),
        "total_evaluations": total,
        "benign_count": benign,
        "malicious_fp_count": len(malicious_records),
    }
    return summary, anomalies


def _parse_iso_utc(value: Any, default_offset_sec: float = 0.0) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone(timedelta(seconds=default_offset_sec)))
    return parsed.astimezone(UTC)


def _analyze_scenarios(
    runs_raw: Any,
    scenarios_rows: list[dict[str, str]],
    traces_stats: dict[str, Any] | None,
    utc_offset_sec: float = 0.0,
) -> tuple[dict[str, Any], int]:
    raw_list = runs_raw if isinstance(runs_raw, list) else []
    warmups_discarded = sum(
        1 for r in raw_list if isinstance(r, dict) and r.get("is_warmup")
    )
    valid_runs = [
        r for r in raw_list if isinstance(r, dict) and not r.get("is_warmup", False)
    ]

    ram_stability = {
        "available": bool(scenarios_rows),
        "orchestrator": _compute_ram_stability(scenarios_rows, "orch_ram_rss_mb"),
        "monitor": _compute_ram_stability(scenarios_rows, "mon_ram_rss_mb"),
        "series": [
            {
                "elapsed_min": round(
                    ((_to_float(row.get("elapsed_s")) or 0.0) / 60.0), 4
                ),
                "orch_ram_rss_mb": _to_float(row.get("orch_ram_rss_mb")),
                "mon_ram_rss_mb": _to_float(row.get("mon_ram_rss_mb")),
            }
            for row in scenarios_rows
            if _to_float(row.get("elapsed_s")) is not None
        ],
    }
    active_process_resources = {
        "available": bool(scenarios_rows),
        "monitor_cpu_pct_norm": compute_stats(
            _extract_column(scenarios_rows, "mon_cpu_pct_norm")
        ),
        "monitor_ram_rss_mb": compute_stats(
            _extract_column(scenarios_rows, "mon_ram_rss_mb")
        ),
        "orchestrator_cpu_pct_norm": compute_stats(
            _extract_column(scenarios_rows, "orch_cpu_pct_norm")
        ),
        "orchestrator_ram_rss_mb": compute_stats(
            _extract_column(scenarios_rows, "orch_ram_rss_mb")
        ),
    }

    if not valid_runs:
        return {
            "available": False,
            "ram_stability": ram_stability,
            "active_process_resources": active_process_resources,
            "traces_stats": traces_stats,
            "latency_breakdown": {"available": False, "n_detections": 0},
            "scenarios": [],
            "overall": {},
            "anomalies": [],
        }, warmups_discarded

    # Latency breakdown across all MALICIOUS detections
    latency_keys = (
        "scheduling_jitter_ms",
        "hunt_ms",
        "features_ms",
        "inference_ms",
        "kill_ms",
        "total_eval_ms",
    )
    latency_buckets: dict[str, list[float]] = {k: [] for k in latency_keys}
    latency_buckets["ml_pipeline_ms"] = []
    latency_buckets["detector_total_ms"] = []
    latency_buckets["external_ttn_sec"] = []
    latency_buckets["overhead_over_horizon_ms"] = []
    latency_buckets["external_kill_tail_ms"] = []

    by_scenario: dict[str, list[dict[str, Any]]] = {}
    anomalies: list[AnomalyRecord] = []
    partial_containment_excluded_runs = 0

    for run in valid_runs:
        res = run.get("scenario_result") or {}
        sid = str(res.get("scenario_id") or "unknown")
        by_scenario.setdefault(sid, []).append(run)

        category = str(res.get("category") or "malware")
        expected_h = _to_float(res.get("expected_horizon"))
        run_idx = run.get("run_index")
        root_pid = res.get("root_pid")
        matched = run.get("matched_audit_records") or []
        mal_rec = _pick_malicious_audit(matched, root_pid)
        surviving = [
            int(p)
            for p in (
                run.get("surviving_pids_after_end")
                or res.get("surviving_pids_after_end")
                or []
            )
            if isinstance(p, int)
        ]
        failed_pids: list[int] = []
        for rec in matched:
            for p in rec.get("failed_pids") or []:
                if isinstance(p, int):
                    failed_pids.append(p)

        if mal_rec is not None:
            ext_ttn = _to_float(run.get("external_ttn_sec"))
            if ext_ttn is None:
                ext_ttn = _to_float(res.get("duration_sec"))
            h_val = _to_float(mal_rec.get("horizon_s"))
            timings = mal_rec.get("timings_ms") or {}

            mal_pid = mal_rec.get("target_pid")
            mal_ts = _parse_iso_utc(
                mal_rec.get("timestamp"), default_offset_sec=utc_offset_sec
            )
            continuing_pids: set[int] = set(surviving)
            for rec in matched:
                rec_pid = rec.get("target_pid")
                if (
                    isinstance(rec_pid, int)
                    and rec_pid != mal_pid
                    and rec.get("verdict") == "BENIGN"
                ):
                    rec_ts = _parse_iso_utc(
                        rec.get("timestamp"), default_offset_sec=utc_offset_sec
                    )
                    if (
                        mal_ts is not None
                        and rec_ts is not None
                        and (rec_ts - mal_ts).total_seconds() > 1.0
                    ):
                        continuing_pids.add(rec_pid)

            if continuing_pids:
                partial_containment_excluded_runs += 1
                involved = sorted(
                    ({int(mal_pid)} if isinstance(mal_pid, int) else set())
                    | continuing_pids
                )
                anomalies.append(
                    AnomalyRecord(
                        source="scenarios",
                        anomaly_type="partial_tree_containment",
                        scenario_id=sid,
                        run_index=run_idx,
                        horizon_s=h_val,
                        expected_horizon_s=expected_h,
                        probability=_to_float(mal_rec.get("probability")),
                        threshold=_to_float(mal_rec.get("threshold")),
                        pids=involved,
                        details=(
                            f"Partial containment: killed PID {mal_pid}, "
                            f"continuing/surviving PIDs={sorted(continuing_pids)}"
                        ),
                    )
                )

            for k in latency_keys:
                val = _to_float(timings.get(k))
                if val is not None:
                    latency_buckets[k].append(max(0.0, val))

            hunt_v = _to_float(timings.get("hunt_ms"))
            feat_v = _to_float(timings.get("features_ms"))
            inf_v = _to_float(timings.get("inference_ms"))
            if hunt_v is not None and feat_v is not None and inf_v is not None:
                latency_buckets["ml_pipeline_ms"].append(
                    max(0.0, hunt_v) + max(0.0, feat_v) + max(0.0, inf_v)
                )

            jitter_v = _to_float(timings.get("scheduling_jitter_ms"))
            total_eval_v = _to_float(timings.get("total_eval_ms"))
            if jitter_v is not None and total_eval_v is not None:
                latency_buckets["detector_total_ms"].append(
                    max(0.0, jitter_v) + max(0.0, total_eval_v)
                )

            if ext_ttn is not None:
                latency_buckets["external_ttn_sec"].append(max(0.0, ext_ttn))
                if h_val is not None and not continuing_pids:
                    child_spawn_offset_s = 0.0
                    target_pid = mal_rec.get("target_pid")
                    if root_pid is not None and target_pid != root_pid:
                        start_utc = _parse_iso_utc(
                            run.get("t_start_utc") or res.get("t_start_utc"),
                            default_offset_sec=0.0,
                        )
                        audit_utc = _parse_iso_utc(
                            mal_rec.get("timestamp"),
                            default_offset_sec=utc_offset_sec,
                        )
                        lifetime_s = _to_float(mal_rec.get("lifetime_s")) or h_val
                        eval_s = (
                            _to_float(timings.get("total_eval_ms")) or 0.0
                        ) / 1000.0
                        if start_utc is not None and audit_utc is not None:
                            child_spawn_offset_s = max(
                                0.0,
                                (audit_utc - start_utc).total_seconds()
                                - (lifetime_s + eval_s),
                            )
                    over_h = max(0.0, (ext_ttn - child_spawn_offset_s - h_val) * 1000.0)
                    latency_buckets["overhead_over_horizon_ms"].append(over_h)
                    jitter = _to_float(timings.get("scheduling_jitter_ms")) or 0.0
                    total_eval = _to_float(timings.get("total_eval_ms")) or 0.0
                    tail = max(0.0, over_h - (max(0.0, jitter) + max(0.0, total_eval)))
                    latency_buckets["external_kill_tail_ms"].append(tail)

        # Anomaly checks
        if category == "malware":
            if mal_rec is None:
                anomalies.append(
                    AnomalyRecord(
                        source="scenarios",
                        anomaly_type="false_negative",
                        scenario_id=sid,
                        run_index=run_idx,
                        horizon_s=None,
                        expected_horizon_s=expected_h,
                        probability=None,
                        threshold=None,
                        pids=[int(p) for p in (run.get("all_pids_observed") or [])],
                        details=f"Malware scenario {sid} run {run_idx} was not blocked",
                    )
                )
            elif expected_h is not None:
                actual_h = _to_float(mal_rec.get("horizon_s"))
                if actual_h is not None and abs(actual_h - expected_h) > 1e-6:
                    anomalies.append(
                        AnomalyRecord(
                            source="scenarios",
                            anomaly_type="horizon_mismatch",
                            scenario_id=sid,
                            run_index=run_idx,
                            horizon_s=actual_h,
                            expected_horizon_s=expected_h,
                            probability=_to_float(mal_rec.get("probability")),
                            threshold=_to_float(mal_rec.get("threshold")),
                            top_signals=dict(mal_rec.get("top_signals") or {}),
                            pids=[int(p) for p in (run.get("all_pids_observed") or [])],
                            details=(
                                f"Triggered at {actual_h}s instead of expected "
                                f"{expected_h}s"
                            ),
                        )
                    )
        elif category == "benign" and mal_rec is not None:
            anomalies.append(
                AnomalyRecord(
                    source="scenarios",
                    anomaly_type="false_positive_benign",
                    scenario_id=sid,
                    run_index=run_idx,
                    horizon_s=_to_float(mal_rec.get("horizon_s")),
                    expected_horizon_s=expected_h,
                    probability=_to_float(mal_rec.get("probability")),
                    threshold=_to_float(mal_rec.get("threshold")),
                    top_signals=dict(mal_rec.get("top_signals") or {}),
                    pids=[int(p) for p in (run.get("all_pids_observed") or [])],
                    details=f"Benign scenario {sid} run {run_idx} triggered FP",
                )
            )

        if surviving or failed_pids:
            anomalies.append(
                AnomalyRecord(
                    source="scenarios",
                    anomaly_type="incomplete_termination",
                    scenario_id=sid,
                    run_index=run_idx,
                    horizon_s=_to_float(mal_rec.get("horizon_s")) if mal_rec else None,
                    expected_horizon_s=expected_h,
                    probability=(
                        _to_float(mal_rec.get("probability")) if mal_rec else None
                    ),
                    threshold=_to_float(mal_rec.get("threshold")) if mal_rec else None,
                    pids=sorted(set(surviving + failed_pids)),
                    details=(f"Surviving PIDs={surviving}, failed_pids={failed_pids}"),
                )
            )

    latency_breakdown: dict[str, Any] = {
        "available": bool(latency_buckets["external_ttn_sec"]),
        "n_detections": len(latency_buckets["external_ttn_sec"]),
        "partial_containment_excluded_runs": partial_containment_excluded_runs,
    }
    for key, vals in latency_buckets.items():
        latency_breakdown[key] = compute_stats(vals)

    # Per-scenario aggregation
    scenario_summaries: list[dict[str, Any]] = []
    malware_total = 0
    malware_blocked = 0
    benign_total = 0
    benign_fp = 0
    all_malware_ttn: list[float] = []

    for sid, runs in by_scenario.items():
        first_res = runs[0].get("scenario_result") or {}
        category = str(first_res.get("category") or "malware")
        mitre = list(first_res.get("mitre_techniques") or [])
        expected_h = _to_float(first_res.get("expected_horizon"))
        name = str(first_res.get("name") or sid)

        total_runs = len(runs)
        blocked_runs = 0
        fp_runs = 0
        missed_runs = 0
        clean_tree_runs = 0
        horizon_counts: dict[str, int] = {}
        ttn_values: list[float] = []
        impact_per_run: list[dict[str, Any]] = []

        for run in runs:
            res = run.get("scenario_result") or {}
            matched = run.get("matched_audit_records") or []
            mal_rec = _pick_malicious_audit(matched, res.get("root_pid"))
            is_blocked = mal_rec is not None or bool(res.get("terminated_externally"))

            if category == "malware":
                malware_total += 1
                if is_blocked:
                    blocked_runs += 1
                    malware_blocked += 1
                else:
                    missed_runs += 1
            elif category == "benign":
                benign_total += 1
                if is_blocked:
                    fp_runs += 1
                    benign_fp += 1
            else:  # boundary
                if is_blocked:
                    blocked_runs += 1
                else:
                    missed_runs += 1

            if mal_rec is not None:
                h_val = _to_float(mal_rec.get("horizon_s"))
                if h_val is not None:
                    h_key = f"{int(h_val)}s" if h_val.is_integer() else f"{h_val}s"
                    horizon_counts[h_key] = horizon_counts.get(h_key, 0) + 1

            surviving = (
                run.get("surviving_pids_after_end")
                or res.get("surviving_pids_after_end")
                or []
            )
            has_failed = any(bool(rec.get("failed_pids")) for rec in matched)
            if not surviving and not has_failed:
                clean_tree_runs += 1

            ttn = _to_float(run.get("external_ttn_sec"))
            if ttn is None:
                ttn = _to_float(res.get("duration_sec"))
            if ttn is not None:
                ttn_values.append(ttn)
                if category == "malware" and is_blocked:
                    all_malware_ttn.append(ttn)

            impact = res.get("impact_metrics")
            if isinstance(impact, dict):
                impact_per_run.append(impact)

        ttn_stats = compute_stats(ttn_values)
        # Aggregate impact_metrics
        impact_agg: dict[str, Any] = {}
        if impact_per_run:
            all_keys: list[str] = []
            for imp in impact_per_run:
                for k in imp:
                    if k not in all_keys:
                        all_keys.append(k)
            for k in all_keys:
                num_vals: list[float] = []
                bool_vals: list[bool] = []
                for imp in impact_per_run:
                    val = imp.get(k)
                    if isinstance(val, bool):
                        bool_vals.append(val)
                    elif isinstance(val, (int, float)):
                        num_vals.append(float(val))
                if num_vals:
                    impact_agg[k] = compute_stats(num_vals)
                elif bool_vals:
                    impact_agg[k] = {
                        "true_count": sum(1 for v in bool_vals if v),
                        "total": len(bool_vals),
                    }

        if category == "malware":
            rate_pct = (blocked_runs / total_runs * 100.0) if total_runs else 0.0
        elif category == "benign":
            rate_pct = (fp_runs / total_runs * 100.0) if total_runs else 0.0
        else:
            rate_pct = (missed_runs / total_runs * 100.0) if total_runs else 0.0

        scenario_summaries.append(
            {
                "scenario_id": sid,
                "name": name,
                "category": category,
                "mitre_techniques": mitre,
                "expected_horizon": expected_h,
                "horizon_distribution": horizon_counts,
                "total_runs": total_runs,
                "blocked_runs": blocked_runs,
                "fp_runs": fp_runs,
                "missed_runs": missed_runs,
                "rate_pct": rate_pct,
                "clean_tree_runs": clean_tree_runs,
                "clean_tree_pct": (
                    clean_tree_runs / total_runs * 100.0 if total_runs else 0.0
                ),
                "ttn_sec": {
                    "n": ttn_stats["n"],
                    "min": ttn_stats["min"],
                    "p50": ttn_stats["p50"],
                    "mean": ttn_stats["mean"],
                    "std": ttn_stats["std"],
                    "max": ttn_stats["max"],
                    "reference_p95": ttn_stats["p95"],
                },
                "raw_ttn_sec": ttn_values,
                "impact_metrics": impact_agg,
                "impact_per_run": impact_per_run,
            }
        )

    overall = {
        "malware_total": malware_total,
        "malware_blocked": malware_blocked,
        "detection_rate_pct": (
            malware_blocked / malware_total * 100.0 if malware_total else None
        ),
        "benign_total": benign_total,
        "benign_fp": benign_fp,
        "benign_fp_rate_pct": (
            benign_fp / benign_total * 100.0 if benign_total else None
        ),
        "malware_ttn_p50_sec": compute_stats(all_malware_ttn).get("p50"),
    }

    return {
        "available": True,
        "ram_stability": ram_stability,
        "active_process_resources": active_process_resources,
        "traces_stats": traces_stats,
        "latency_breakdown": latency_breakdown,
        "scenarios": scenario_summaries,
        "overall": overall,
        "anomalies": [asdict(a) for a in anomalies],
    }, warmups_discarded


def _discover_thresholds(
    env_info: dict[str, Any] | None,
    scenarios_block: dict[str, Any],
    overhead_audit: list[dict[str, Any]],
    scenarios_audit: list[dict[str, Any]],
) -> dict[str, float]:
    thresholds: dict[str, float] = {}
    if isinstance(env_info, dict) and isinstance(env_info.get("thresholds"), dict):
        for k, v in env_info["thresholds"].items():
            val = _to_float(v)
            if val is not None:
                thresholds[str(k)] = val
    for rec in [*overhead_audit, *scenarios_audit]:
        h_val = _to_float(rec.get("horizon_s"))
        t_val = _to_float(rec.get("threshold"))
        if h_val is not None and t_val is not None:
            key = f"{int(h_val)}s" if h_val.is_integer() else f"{h_val}s"
            thresholds.setdefault(key, t_val)
    return thresholds


def analyze_run(run_dir: Path) -> dict[str, Any]:
    """Load and aggregate all Stage 2 artifacts from a benchmark run directory."""
    run_path = Path(run_dir)
    env_info = _load_json(run_path / "env_info.json")
    if not isinstance(env_info, dict):
        env_info = {}

    baseline_dir = run_path / "baseline"
    overhead_dir = run_path / "overhead"
    scenarios_dir = run_path / "scenarios"

    base_idle_rows = _load_csv_rows(baseline_dir / "idle_metrics.csv")
    over_idle_rows = _load_csv_rows(overhead_dir / "idle_metrics.csv")
    base_macro_rows = _load_csv_rows(baseline_dir / "macro_metrics.csv")
    over_macro_rows = _load_csv_rows(overhead_dir / "macro_metrics.csv")

    idle_summary = _analyze_idle_metrics(base_idle_rows, over_idle_rows)

    base_macro_raw = _load_json(baseline_dir / "macro_workload.json")
    over_macro_raw = _load_json(overhead_dir / "macro_workload.json")
    macro_summary, base_warmups, over_warmups = _analyze_macro_workload(
        base_macro_raw, over_macro_raw, base_macro_rows, over_macro_rows
    )

    overhead_traces = _load_json(overhead_dir / "traces_stats.json")
    overhead_audit = _load_jsonl(overhead_dir / "audit.jsonl")
    overhead_audit_summary, overhead_anomalies = _analyze_overhead_audit(overhead_audit)

    scenarios_csv = scenarios_dir / "scenarios_metrics.csv"
    if not scenarios_csv.exists():
        scenarios_csv = scenarios_dir / "attacks_metrics.csv"
    scenarios_rows = _load_csv_rows(scenarios_csv)
    scenarios_runs_raw = _load_json(scenarios_dir / "runs_raw.json")
    scenarios_traces = _load_json(scenarios_dir / "traces_stats.json")
    scenarios_audit = _load_jsonl(scenarios_dir / "audit.jsonl")

    utc_offset = _to_float(env_info.get("utc_offset_sec")) or 0.0
    scenarios_summary, scen_warmups = _analyze_scenarios(
        scenarios_runs_raw,
        scenarios_rows,
        scenarios_traces if isinstance(scenarios_traces, dict) else None,
        utc_offset_sec=utc_offset,
    )

    all_anomalies = [asdict(a) for a in overhead_anomalies] + list(
        scenarios_summary.get("anomalies", [])
    )
    thresholds = _discover_thresholds(
        env_info, scenarios_summary, overhead_audit, scenarios_audit
    )

    result = {
        "run_dir": str(run_path),
        "run_name": run_path.name,
        "env_info": env_info,
        "thresholds": thresholds,
        "warmups_discarded": {
            "baseline_macro": base_warmups,
            "overhead_macro": over_warmups,
            "scenarios": scen_warmups,
            "total": base_warmups + over_warmups + scen_warmups,
        },
        "system_overhead": {
            "available": bool(
                idle_summary["baseline"]["available"]
                or idle_summary["overhead"]["available"]
                or macro_summary["available"]
            ),
            "idle": idle_summary,
            "macro_workload": macro_summary,
            "traces_stats": (
                overhead_traces if isinstance(overhead_traces, dict) else None
            ),
            "audit": overhead_audit_summary,
        },
        "scenarios": scenarios_summary,
        "anomalies": all_anomalies,
    }
    return dict(sanitize_json(result))
