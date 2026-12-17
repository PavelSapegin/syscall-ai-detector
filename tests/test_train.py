from __future__ import annotations

import json
import math
from pathlib import Path

import numpy as np
import pandas as pd
from src.train import find_optimal_threshold_edr, load_dataset, train_and_evaluate


def test_find_optimal_threshold_edr_respects_max_fpr() -> None:
    y_true = np.array([0] * 100 + [1] * 20)
    # 10 benign have proba=0.4, 90 benign have proba=0.1
    # 15 malware have proba=0.8, 5 malware have proba=0.3
    y_proba = np.array([0.4] * 10 + [0.1] * 90 + [0.8] * 15 + [0.3] * 5)
    thresh, rec = find_optimal_threshold_edr(y_true, y_proba, max_fpr=0.02)
    fpr = float(np.sum((y_proba >= thresh) & (y_true == 0)) / 100)
    assert fpr <= 0.02
    assert rec == 15 / 20


def test_load_dataset_excludes_process_counts_and_normalizes_nan(
    tmp_path: Path,
) -> None:
    df = pd.DataFrame(
        [
            {
                "sample_id": "s1",
                "trace_file": "t1.jsonl",
                "root_pid": 10,
                "horizon": 5,
                "label_binary": 0,
                "n_ProcessStart": 1,
                "n_ProcessStop": 0,
                "n_fio_create": np.nan,
                "t_first_FileIOCreate": np.nan,
                "t_first_FileIOWrite": np.nan,
                "iosize_mean": np.nan,
            }
        ]
    )
    csv_path = tmp_path / "features.csv"
    df.to_csv(csv_path, index=False)

    X, _, _, feature_cols, _ = load_dataset(csv_path, horizon=5)
    assert "n_ProcessStart" not in feature_cols
    assert "n_ProcessStop" not in feature_cols
    assert "t_first_FileIOCreate" not in feature_cols
    assert X["n_fio_create"].iloc[0] == 0.0
    assert math.isnan(float(X["t_first_FileIOWrite"].iloc[0]))
    assert math.isnan(float(X["iosize_mean"].iloc[0]))


def test_train_and_evaluate_caps_spw_and_saves_edr_threshold(
    tmp_path: Path,
) -> None:
    rows = []
    for i in range(40):
        is_mal = 1 if i < 4 else 0
        rows.append(
            {
                "sample_id": f"s_{i}",
                "trace_file": f"trace_{i % 6}.jsonl",
                "root_pid": 100 + i,
                "horizon": 5,
                "label_binary": is_mal,
                "n_events": 200 if is_mal else 20,
                "n_fio_create": 100 if is_mal else 10,
            }
        )
    csv_path = tmp_path / "features.csv"
    pd.DataFrame(rows).to_csv(csv_path, index=False)

    out_dir = tmp_path / "models"
    train_and_evaluate(
        data_path=csv_path,
        horizon=5,
        n_trials=0,
        n_splits=3,
        output_dir=out_dir,
        max_fpr=0.05,
    )
    metrics = json.loads(
        (out_dir / "metrics_horizon_5s.json").read_text(encoding="utf-8")
    )
    assert "optimal_threshold_edr" in metrics
    assert "optimal_threshold_f1" in metrics
    assert metrics["best_hyperparameters"]["scale_pos_weight"] <= 3.0
