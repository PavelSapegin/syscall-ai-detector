from __future__ import annotations

import math
from datetime import datetime

from src.features import (
    extract_features,
    is_nan_preserving_feature,
    normalize_feature_value,
)


def test_extract_features_removes_leakage_and_duplicates() -> None:
    t0 = datetime(2026, 11, 27, 0, 0, 0)
    events = [
        {
            "Timestamp": "2026-11-27 00:00:00.000000",
            "EventType": "ProcessStart",
            "ProcessID": 100,
            "ParentProcessID": 1,
            "ImageFileName": "root.exe",
        },
        {
            "Timestamp": "2026-11-27 00:00:01.000000",
            "EventType": "FileIOCreate",
            "ProcessID": 100,
            "FileName": r"C:\Temp\a.txt",
        },
        {
            "Timestamp": "2026-11-27 00:00:02.000000",
            "EventType": "RegistrySetValue",
            "ProcessID": 100,
            "KeyName": r"HKCU\Software\Test\Runtime\Key",
        },
    ]
    feats = extract_features(events, t0, 5.0)
    for forbidden in (
        "t_first_ProcessStart",
        "t_first_ProcessStop",
        "n_FileIOCreate",
        "n_FileIOWrite",
        "n_RegistryCreate",
        "n_RegistrySetValue",
    ):
        assert forbidden not in feats

    # Root ProcessStart must NOT be counted as child or depth 1
    assert feats["n_children_spawned"] == 0
    assert feats["max_tree_depth"] == 0
    # "\Runtime\" must NOT trigger persistence
    assert feats["n_reg_persistence"] == 0
    # Present features
    assert feats["n_fio_create"] == 1
    assert feats["n_reg_setvalue"] == 1


def test_extract_features_counts_real_children_and_run_persistence() -> None:
    t0 = datetime(2026, 11, 27, 0, 0, 0)
    events = [
        {
            "Timestamp": "2026-11-27 00:00:00.000000",
            "EventType": "ProcessStart",
            "ProcessID": 100,
            "ParentProcessID": 1,
            "ImageFileName": "root.exe",
        },
        {
            "Timestamp": "2026-11-27 00:00:01.000000",
            "EventType": "ProcessStart",
            "ProcessID": 200,
            "ParentProcessID": 100,
            "ImageFileName": "cmd.exe",
        },
        {
            "Timestamp": "2026-11-27 00:00:02.000000",
            "EventType": "RegistrySetValue",
            "ProcessID": 200,
            "KeyName": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        },
    ]
    feats = extract_features(events, t0, 5.0)
    assert feats["n_children_spawned"] == 1
    assert feats["max_tree_depth"] == 1
    assert feats["n_reg_persistence"] == 1


def test_nan_preserving_convention() -> None:
    assert is_nan_preserving_feature("t_first_FileIOCreate") is True
    assert is_nan_preserving_feature("iat_mean") is True
    assert is_nan_preserving_feature("iosize_mean") is True
    assert is_nan_preserving_feature("write_to_create_ratio") is True
    assert is_nan_preserving_feature("n_fio_create") is False
    assert is_nan_preserving_feature("has_lolbin_cmd") is False

    assert math.isnan(normalize_feature_value("t_first_FileIOCreate", None))
    assert math.isnan(normalize_feature_value("iosize_mean", float("nan")))
    assert normalize_feature_value("n_fio_create", None) == 0.0
    assert normalize_feature_value("n_fio_create", float("nan")) == 0.0
