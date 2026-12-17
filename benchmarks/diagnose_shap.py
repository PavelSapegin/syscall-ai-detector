"""SHAP diagnostics CLI for Syscall AI Detector XGBoost models."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

import numpy as np
import xgboost as xgb

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.features import normalize_feature_value
from src.orchestrator.features_adapter import FeaturesAdapter


def load_booster_and_threshold(
    models_dir: Path, horizon: int
) -> tuple[xgb.Booster, float | None, list[str] | None]:
    """Load XGBoost booster, calibrated threshold, and reference feature names."""
    model_path = models_dir / f"xgboost_horizon_{horizon}s.json"
    if not model_path.exists():
        raise FileNotFoundError(f"Model file not found: {model_path}")
    booster = xgb.Booster()
    booster.load_model(str(model_path))

    threshold: float | None = None
    metrics_path = models_dir / f"metrics_horizon_{horizon}s.json"
    if metrics_path.exists():
        data = json.loads(metrics_path.read_text(encoding="utf-8"))
        raw_t = data.get("optimal_threshold_edr")
        if not isinstance(raw_t, (int, float)):
            raw_t = data.get("optimal_threshold_f1")
        if isinstance(raw_t, (int, float)):
            threshold = float(raw_t)

    ref_path = models_dir / f"reference_features_horizon_{horizon}s.json"
    feature_names: list[str] | None = None
    if ref_path.exists():
        loaded = json.loads(ref_path.read_text(encoding="utf-8"))
        if isinstance(loaded, list):
            feature_names = [str(x) for x in loaded]
    if feature_names is None and booster.feature_names is not None:
        feature_names = list(booster.feature_names)
    return booster, threshold, feature_names


def top_importance(
    booster: xgb.Booster, importance_type: str, top_n: int = 15
) -> list[tuple[str, float]]:
    """Return top-N features sorted by XGBoost importance score."""
    scores = booster.get_score(importance_type=importance_type)
    ranked = sorted(
        (
            (str(k), float(v[0]) if isinstance(v, list) else float(v))
            for k, v in scores.items()
        ),
        key=lambda item: item[1],
        reverse=True,
    )
    return ranked[:top_n]


def _parse_ts(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw:
        return None
    normalized = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        return datetime.fromisoformat(normalized)
    except ValueError:
        return None


def collect_pid_events(
    traces_path: Path, target_pid: int, include_descendants: bool = False
) -> tuple[list[dict[str, Any]], datetime, set[int]]:
    """Load events for target_pid (and optionally descendants) from JSONL traces."""
    all_events: list[dict[str, Any]] = []
    for line in traces_path.read_text(encoding="utf-8", errors="replace").splitlines():
        text = line.strip()
        if not text:
            continue
        try:
            ev = json.loads(text)
        except json.JSONDecodeError:
            continue
        if isinstance(ev, dict):
            all_events.append(ev)

    tracked_pids: set[int] = {target_pid}
    if include_descendants:
        changed = True
        while changed:
            changed = False
            for ev in all_events:
                if ev.get("EventType") == "ProcessStart":
                    pid = ev.get("ProcessID")
                    ppid = ev.get("ParentProcessID")
                    if (
                        isinstance(pid, int)
                        and isinstance(ppid, int)
                        and ppid in tracked_pids
                        and pid not in tracked_pids
                    ):
                        tracked_pids.add(pid)
                        changed = True

    pid_events = [ev for ev in all_events if ev.get("ProcessID") in tracked_pids]
    if not pid_events:
        raise ValueError(f"No events found for PID {target_pid} in {traces_path}")

    start_times: list[datetime] = []
    for ev in pid_events:
        if ev.get("ProcessID") == target_pid and ev.get("EventType") == "ProcessStart":
            ts = _parse_ts(ev.get("Timestamp"))
            if ts is not None:
                start_times.append(ts)
    if not start_times:
        for ev in pid_events:
            ts = _parse_ts(ev.get("Timestamp"))
            if ts is not None:
                start_times.append(ts)
    if not start_times:
        raise ValueError(f"Could not determine start timestamp for PID {target_pid}")
    return pid_events, min(start_times), tracked_pids


def explain_dmatrix(
    booster: xgb.Booster,
    dmatrix: xgb.DMatrix,
    feature_names: list[str],
    raw_features: dict[str, Any],
    top_n: int = 10,
) -> dict[str, Any]:
    """Compute probability and exact TreeSHAP contributions via pred_contribs."""
    proba = float(booster.predict(dmatrix)[0])
    contribs = booster.predict(dmatrix, pred_contribs=True)[0]
    base_value = float(contribs[-1])
    shap_values = contribs[:-1]
    logit = float(np.sum(contribs))

    rows: list[dict[str, Any]] = []
    for idx, name in enumerate(feature_names):
        shap_val = float(shap_values[idx])
        fval = normalize_feature_value(name, raw_features.get(name))
        rows.append({"feature": name, "value": fval, "shap": shap_val})

    pos = sorted(
        (r for r in rows if r["shap"] > 0),
        key=lambda r: float(r["shap"]),
        reverse=True,
    )[:top_n]
    neg = sorted(
        (r for r in rows if r["shap"] < 0),
        key=lambda r: float(r["shap"]),
    )[:top_n]
    return {
        "probability": proba,
        "base_value": base_value,
        "logit": logit,
        "top_malicious": pos,
        "top_benign": neg,
    }


def _print_global_summary(models_dir: Path, horizons: list[int]) -> None:
    for h in horizons:
        model_path = models_dir / f"xgboost_horizon_{h}s.json"
        if not model_path.exists():
            print(f"[Horizon {h}s] model not found at {model_path}")
            continue
        booster, threshold, _ = load_booster_and_threshold(models_dir, h)
        thresh_str = f"{threshold:.4f}" if threshold is not None else "n/a"
        print(f"=== Horizon {h}s | Threshold T* = {thresh_str} ===")
        gain_top = top_importance(booster, "gain", 15)
        weight_top = top_importance(booster, "weight", 15)
        print("Top-15 by GAIN:")
        for idx, (feat, score) in enumerate(gain_top, start=1):
            print(f"  {idx:2d}. {feat:<32s} gain={score:.4f}")
        print("Top-15 by WEIGHT:")
        for idx, (feat, score) in enumerate(weight_top, start=1):
            print(f"  {idx:2d}. {feat:<32s} weight={int(score)}")
        print()


def _print_pid_explanation(
    models_dir: Path,
    traces_path: Path,
    pid: int,
    horizon: int,
    include_descendants: bool,
) -> None:
    booster, threshold, feature_names = load_booster_and_threshold(models_dir, horizon)
    ref_path = models_dir / f"reference_features_horizon_{horizon}s.json"
    if not ref_path.exists():
        raise FileNotFoundError(f"Reference features file not found: {ref_path}")

    events, t_start, tracked_pids = collect_pid_events(
        traces_path, pid, include_descendants=include_descendants
    )
    adapter = FeaturesAdapter(ref_path)
    dmatrix, raw_features = adapter.build_feature_matrix(
        events, t_start, float(horizon), feature_names=feature_names
    )
    names = feature_names or adapter.reference_features
    res = explain_dmatrix(booster, dmatrix, names, raw_features, top_n=10)

    thresh_str = f"{threshold:.4f}" if threshold is not None else "n/a"
    verdict = (
        "MALICIOUS"
        if threshold is not None and res["probability"] >= threshold
        else "BENIGN"
    )
    print(
        f"=== SHAP Diagnostics | PID={pid} | TreePIDs={sorted(tracked_pids)} | "
        f"Horizon={horizon}s ==="
    )
    print(
        f"Events={len(events)} | Probability={res['probability']:.4f} "
        f"(T*={thresh_str}) -> {verdict}"
    )
    print(
        f"Base value (logit)={res['base_value']:.4f} | Total logit={res['logit']:.4f}"
    )
    print("\nTop-10 pushing toward MALICIOUS (+SHAP):")
    for idx, item in enumerate(res["top_malicious"], start=1):
        print(
            f"  {idx:2d}. {item['feature']:<32s} "
            f"val={item['value']:<10.4g} shap={item['shap']:+.4f}"
        )
    print("\nTop-10 pushing toward BENIGN (-SHAP):")
    for idx, item in enumerate(res["top_benign"], start=1):
        print(
            f"  {idx:2d}. {item['feature']:<32s} "
            f"val={item['value']:<10.4g} shap={item['shap']:+.4f}"
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="SHAP diagnostics for Syscall AI Detector XGBoost models"
    )
    parser.add_argument("--models-dir", type=Path, default=Path("out/models"))
    parser.add_argument("--traces", type=Path, default=None)
    parser.add_argument("--pid", type=int, default=None)
    parser.add_argument("--horizon", type=int, choices=[5, 10, 30], default=5)
    parser.add_argument("--include-descendants", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.traces is None:
        _print_global_summary(args.models_dir, [5, 10, 30])
        return 0
    if args.pid is None:
        raise SystemExit("--pid is required when --traces is specified")
    _print_pid_explanation(
        args.models_dir,
        args.traces,
        args.pid,
        args.horizon,
        args.include_descendants,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
