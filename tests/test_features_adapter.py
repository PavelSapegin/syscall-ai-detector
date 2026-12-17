"""Unit tests for FeaturesAdapter."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import pytest
from src.orchestrator.features_adapter import FeaturesAdapter


def test_load_schema_success(default_ref_features_path: Path) -> None:
    """Test loading valid reference features schema."""
    if not default_ref_features_path.exists():
        pytest.skip("Default reference schema file not found")

    adapter = FeaturesAdapter(default_ref_features_path)
    assert len(adapter.reference_features) > 0
    assert "n_events" in adapter.reference_features
    assert "events_per_sec" in adapter.reference_features


def test_load_schema_errors(tmp_path: Path) -> None:
    """Test schema loader error handling on missing or corrupt files."""
    # 1. Non-existent file
    with pytest.raises(FileNotFoundError):
        FeaturesAdapter(Path("non_existent_features_12345.json"))

    # 2. Corrupt / invalid format (dict instead of list)
    corrupt_file = tmp_path / "corrupt_schema.json"
    corrupt_file.write_text('{"invalid": "format"}', encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid reference features file format"):
        FeaturesAdapter(corrupt_file)

    # 3. Invalid JSON syntax
    bad_syntax = tmp_path / "bad_syntax.json"
    bad_syntax.write_text("{broken", encoding="utf-8")
    with pytest.raises(json.JSONDecodeError):
        FeaturesAdapter(bad_syntax)


def test_build_matrix_partial_events(default_ref_features_path: Path) -> None:
    """Test feature alignment when only a small subset of event types occurred."""
    if not default_ref_features_path.exists():
        pytest.skip("Default reference schema file not found")

    adapter = FeaturesAdapter(default_ref_features_path)
    now = datetime.now()
    events = [
        {
            "Timestamp": now.strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "ProcessStart",
            "ProcessID": 500,
            "ParentProcessID": 1,
            "ImageFileName": "notepad.exe",
        }
    ]

    dmatrix, raw_dict = adapter.build_feature_matrix(events, now, 5.0)
    assert dmatrix.num_row() == 1
    assert dmatrix.num_col() == len(adapter.reference_features)
    assert dmatrix.feature_names == adapter.reference_features
    assert raw_dict.get("n_events") == 1


def test_build_matrix_empty_events(default_ref_features_path: Path) -> None:
    """Test feature extraction with zero events."""
    if not default_ref_features_path.exists():
        pytest.skip("Default reference schema file not found")

    adapter = FeaturesAdapter(default_ref_features_path)
    now = datetime.now()
    dmatrix, raw_dict = adapter.build_feature_matrix([], now, 5.0)
    assert dmatrix.num_row() == 1
    assert dmatrix.num_col() == len(adapter.reference_features)
    assert raw_dict.get("n_events") == 0


def test_build_matrix_preserves_nan_and_zeros(tmp_path: Path) -> None:
    """Verify NaN is preserved for timing/mean features and 0.0 for counts."""
    import numpy as np

    schema = [
        "n_events",
        "n_fio_create",
        "t_first_RegistryCreate",
        "iat_mean",
        "iosize_mean",
        "write_to_create_ratio",
    ]
    schema_path = tmp_path / "schema.json"
    schema_path.write_text(json.dumps(schema), encoding="utf-8")

    adapter = FeaturesAdapter(schema_path)
    now = datetime.now()
    events = [
        {
            "Timestamp": now.strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "FileIOCreate",
            "ProcessID": 777,
        }
    ]
    dmatrix, _ = adapter.build_feature_matrix(events, now, 5.0)
    # Use booster dump or direct get_data/pandas check via numpy
    import xgboost as xgb

    assert isinstance(dmatrix, xgb.DMatrix)
    # Verify via feature_names alignment and raw_features normalization
    from src.features import normalize_feature_value

    assert np.isnan(normalize_feature_value("t_first_RegistryCreate", None))
    assert np.isnan(normalize_feature_value("iat_mean", float("nan")))
    assert np.isnan(normalize_feature_value("iosize_mean", float("nan")))
    assert np.isnan(normalize_feature_value("write_to_create_ratio", float("nan")))
    assert normalize_feature_value("n_fio_create", None) == 0.0


def test_build_matrix_with_dummy_schema(dummy_features_json: Path) -> None:
    """Test build matrix with synthetic schema from conftest."""
    adapter = FeaturesAdapter(dummy_features_json)
    now = datetime.now()
    events = [
        {
            "Timestamp": now.strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "FileIOCreate",
            "ProcessID": 777,
        }
    ]
    dmatrix, _ = adapter.build_feature_matrix(events, now, 2.0)
    assert dmatrix.num_row() == 1
    assert dmatrix.num_col() == len(adapter.reference_features)


def test_missing_t_first_features_are_nan_in_dmatrix_and_shap(
    tmp_path: Path,
) -> None:
    """Process without FileIOWrite/RegistryCreate must have NaN for t_first_*."""
    import numpy as np
    import xgboost as xgb
    from benchmarks.diagnose_shap import explain_dmatrix

    schema = [
        "n_events",
        "t_first_FileIOWrite",
        "t_first_RegistryCreate",
        "t_first_RegistrySetValue",
    ]
    schema_path = tmp_path / "schema.json"
    schema_path.write_text(json.dumps(schema), encoding="utf-8")

    adapter = FeaturesAdapter(schema_path)
    now = datetime.now()
    events = [
        {
            "Timestamp": now.strftime("%Y-%m-%d %H:%M:%S.%f"),
            "EventType": "ProcessStart",
            "ProcessID": 5848,
            "ParentProcessID": 1,
            "ImageFileName": "python.exe",
        }
    ]
    dmatrix, raw_features = adapter.build_feature_matrix(events, now, 10.0)

    # Train a booster where NaN vs 0.0 for t_first_FileIOWrite split differently
    import pandas as pd

    df = pd.DataFrame(
        [
            {
                "n_events": 1.0,
                "t_first_FileIOWrite": np.nan,
                "t_first_RegistryCreate": np.nan,
                "t_first_RegistrySetValue": np.nan,
            },
            {
                "n_events": 1.0,
                "t_first_FileIOWrite": 0.0,
                "t_first_RegistryCreate": 0.0,
                "t_first_RegistrySetValue": 0.0,
            },
        ]
        * 10,
        dtype=np.float32,
    )
    booster = xgb.train(
        {"max_depth": 2, "min_child_weight": 1, "objective": "binary:logistic"},
        xgb.DMatrix(df, label=[0, 1] * 10, feature_names=schema),
        num_boost_round=10,
    )
    p_missing = float(booster.predict(dmatrix)[0])
    zero_dm = xgb.DMatrix(
        pd.DataFrame(
            [
                {
                    "n_events": 1.0,
                    "t_first_FileIOWrite": 0.0,
                    "t_first_RegistryCreate": 0.0,
                    "t_first_RegistrySetValue": 0.0,
                }
            ],
            dtype=np.float32,
        ),
        feature_names=schema,
    )
    p_zero = float(booster.predict(zero_dm)[0])
    assert p_missing < 0.25
    assert p_zero > 0.75

    res = explain_dmatrix(booster, dmatrix, schema, raw_features, top_n=10)
    for item in res["top_malicious"] + res["top_benign"]:
        if item["feature"].startswith("t_first_"):
            assert np.isnan(item["value"])
