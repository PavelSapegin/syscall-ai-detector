from __future__ import annotations

import json
from pathlib import Path

from src.build_dataset import build_samples_for_trace, process_all


def test_valid_deduplication_and_dead_process_filtering(tmp_path: Path) -> None:
    valid_dir = tmp_path / "traces" / "valid"
    valid_dir.mkdir(parents=True)
    trace = valid_dir / "session.jsonl"
    # Root PID 100 starts at t=0 and stops at t=3.0s; child PID 200 starts at t=1.0s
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
            "ImageFileName": "child.exe",
        },
        {
            "Timestamp": "2026-11-27 00:00:01.500000",
            "EventType": "FileIOCreate",
            "ProcessID": 200,
            "FileName": r"C:\Temp\x.txt",
        },
        {
            "Timestamp": "2026-11-27 00:00:03.000000",
            "EventType": "ProcessStop",
            "ProcessID": 100,
        },
    ]
    trace.write_text("\n".join(json.dumps(e) for e in events), encoding="utf-8")

    samples = build_samples_for_trace(trace, "valid")
    # Child PID 200 must NOT become a duplicate root sample
    assert [s["root_pid"] for s in samples] == [100]

    out_dir = tmp_path / "out"
    process_all(tmp_path / "traces", out_dir)
    import pandas as pd

    df = pd.read_parquet(out_dir / "features.parquet")
    # Alive at 2s, dead before 5s/10s/30s (t_stop=3.0s)
    assert list(df["horizon"]) == [2]


def test_malware_uses_earliest_process_start_as_t_start(tmp_path: Path) -> None:
    mal_dir = tmp_path / "traces" / "malware"
    mal_dir.mkdir(parents=True)
    trace = mal_dir / "sample.jsonl"
    events = [
        {
            "Timestamp": "2026-11-27 00:00:00.000000",
            "EventType": "FileIOCreate",
            "ProcessID": 999,
            "FileName": r"C:\harness\runner.py",
        },
        {
            "Timestamp": "2026-11-27 00:00:02.000000",
            "EventType": "ProcessStart",
            "ProcessID": 500,
            "ParentProcessID": 999,
            "ImageFileName": "malware.exe",
        },
    ]
    trace.write_text("\n".join(json.dumps(e) for e in events), encoding="utf-8")

    samples = build_samples_for_trace(trace, "malware")
    assert len(samples) == 1
    assert samples[0]["is_malware"] is True
    assert samples[0]["root_pid"] == 500
    assert samples[0]["t_start_source"] == "process_start"
    assert samples[0]["t_start_gap_s"] == 0.0
