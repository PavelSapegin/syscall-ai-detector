from __future__ import annotations

import json
from pathlib import Path

import pytest
from scripts.data_collection.art_extractor import load_atomic_test
from scripts.data_collection.common import (
    ManifestStore,
    filter_trace_by_process_tree,
    safe_rmtree,
    validate_malware_trace,
    validate_valid_trace,
)
from scripts.data_collection.prune_broken_malware import (
    find_broken_malware_traces,
)
from scripts.data_collection.prune_broken_malware import (
    main as prune_main,
)


def test_filter_trace_by_process_tree_out_of_order(tmp_path: Path) -> None:
    raw = tmp_path / "raw.jsonl"
    out = tmp_path / "filtered.jsonl"
    # Out-of-order: grandchild FileIO appears BEFORE ProcessStart events
    events = [
        {
            "Timestamp": "2026-11-27 00:00:02.000000",
            "EventType": "FileIOCreate",
            "ProcessID": 300,
            "FileName": r"C:\Temp\TrainSim_g.txt",
        },
        {
            "Timestamp": "2026-11-27 00:00:01.000000",
            "EventType": "FileIOCreate",
            "ProcessID": 999,
            "FileName": r"C:\Windows\System32\svchost.log",
        },
        {
            "Timestamp": "2026-11-27 00:00:00.000000",
            "EventType": "ProcessStart",
            "ProcessID": 100,
            "ParentProcessID": 1,
        },
        {
            "Timestamp": "2026-11-27 00:00:00.500000",
            "EventType": "ProcessStart",
            "ProcessID": 200,
            "ParentProcessID": 100,
        },
        {
            "Timestamp": "2026-11-27 00:00:01.500000",
            "EventType": "ProcessStart",
            "ProcessID": 300,
            "ParentProcessID": 200,
        },
    ]
    raw.write_text("\n".join(json.dumps(e) for e in events), encoding="utf-8")

    res = filter_trace_by_process_tree(raw, out, root_pid=100)
    assert res["family_pids"] == [100, 200, 300]
    assert res["total_events"] == 4
    assert res["has_root_process_start"] is True
    assert res["lifetime_s"] == pytest.approx(2.0)

    kept_pids = {
        json.loads(line)["ProcessID"]
        for line in out.read_text(encoding="utf-8").splitlines()
    }
    assert kept_pids == {100, 200, 300}


def test_validate_malware_trace(tmp_path: Path) -> None:
    no_ps = tmp_path / "no_ps.jsonl"
    no_ps.write_text(
        "\n".join(
            json.dumps(
                {
                    "Timestamp": f"2026-11-27 00:00:{i:02d}.000000",
                    "EventType": "FileIOCreate",
                    "ProcessID": 100,
                }
            )
            for i in range(45)
        ),
        encoding="utf-8",
    )
    res_no_ps = validate_malware_trace(no_ps, root_pid=100, min_events=40)
    assert res_no_ps["valid"] is False
    assert "missing_process_start" in res_no_ps["reason"]

    too_few = tmp_path / "too_few.jsonl"
    too_few.write_text(
        json.dumps(
            {
                "Timestamp": "2026-11-27 00:00:00.000000",
                "EventType": "ProcessStart",
                "ProcessID": 100,
            }
        ),
        encoding="utf-8",
    )
    res_few = validate_malware_trace(too_few, root_pid=100, min_events=40)
    assert res_few["valid"] is False
    assert "too_few_events" in res_few["reason"]

    good = tmp_path / "good.jsonl"
    lines = [
        json.dumps(
            {
                "Timestamp": "2026-11-27 00:00:00.000000",
                "EventType": "ProcessStart",
                "ProcessID": 100,
            }
        )
    ]
    lines.extend(
        json.dumps(
            {
                "Timestamp": f"2026-11-27 00:00:{1 + (i % 35):02d}.000000",
                "EventType": "FileIOCreate",
                "ProcessID": 100,
            }
        )
        for i in range(45)
    )
    good.write_text("\n".join(lines), encoding="utf-8")
    res_good = validate_malware_trace(good, root_pid=100, min_events=40)
    assert res_good["valid"] is True
    assert res_good["lifetime_s"] >= 30.0


def test_validate_valid_trace_counts_long_roots_only(tmp_path: Path) -> None:
    trace = tmp_path / "valid.jsonl"
    events = [
        # Root 100 lives 35s
        {
            "Timestamp": "2026-11-27 00:00:00.000000",
            "EventType": "ProcessStart",
            "ProcessID": 100,
            "ParentProcessID": 1,
        },
        # Child 200 of 100 lives 34s -> NOT a root
        {
            "Timestamp": "2026-11-27 00:00:01.000000",
            "EventType": "ProcessStart",
            "ProcessID": 200,
            "ParentProcessID": 100,
        },
        # Short root 300 dies at 5s -> NOT long root
        {
            "Timestamp": "2026-11-27 00:00:02.000000",
            "EventType": "ProcessStart",
            "ProcessID": 300,
            "ParentProcessID": 1,
        },
        {
            "Timestamp": "2026-11-27 00:00:07.000000",
            "EventType": "ProcessStop",
            "ProcessID": 300,
        },
        {
            "Timestamp": "2026-11-27 00:00:35.000000",
            "EventType": "ProcessStop",
            "ProcessID": 100,
        },
    ]
    trace.write_text("\n".join(json.dumps(e) for e in events), encoding="utf-8")
    res = validate_valid_trace(trace, min_long_roots=1, min_lifetime_s=30.0)
    assert res["valid"] is True
    assert res["total_roots"] == 2
    assert res["long_roots"] == 1


def test_art_extractor_substitutes_args_and_urls(tmp_path: Path) -> None:
    tech_dir = tmp_path / "atomics" / "T1105"
    tech_dir.mkdir(parents=True)
    yaml_content = """
attack_technique: T1105
atomic_tests:
  - name: Linux only test
    supported_platforms:
      - linux
    executor:
      name: sh
      command: curl http://example.com/a
  - name: Windows download test
    supported_platforms:
      - windows
    input_arguments:
      remote_url:
        default: https://raw.githubusercontent.com/example/file.txt
      dest:
        default: C:\\Temp\\TrainSim_dl.txt
    executor:
      name: powershell
      command: "Invoke-WebRequest #{remote_url} -OutFile #{dest}"
      cleanup_command: "Remove-Item #{dest} -Force"
"""
    (tech_dir / "T1105.yaml").write_text(yaml_content, encoding="utf-8")

    spec = load_atomic_test(
        tmp_path / "atomics",
        "T1105",
        test_number=1,
        local_http_base="http://127.0.0.1:54321",
    )
    assert spec is not None
    assert spec.executor == "powershell"
    assert "http://127.0.0.1:54321/payload.bin" in spec.command
    assert "https://raw.githubusercontent.com" not in spec.command
    assert r"C:\Temp\TrainSim_dl.txt" in spec.command
    assert "Remove-Item" in spec.cleanup_command


def test_manifest_store_resume_and_safe_rmtree(tmp_path: Path) -> None:
    manifest = ManifestStore(tmp_path / "manifest.json")
    assert manifest.is_completed("TaskA") is False
    manifest.record("TaskA", {"status": "OK"})
    manifest.record("TaskB", {"status": "INVALID"})

    reloaded = ManifestStore(tmp_path / "manifest.json")
    assert reloaded.is_completed("TaskA") is True
    assert reloaded.is_completed("TaskB") is False

    bad_dir = tmp_path / "unsafe_dir"
    bad_dir.mkdir()
    with pytest.raises(ValueError, match="Refusing to remove"):
        safe_rmtree(bad_dir)

    good_dir = tmp_path / "TrainSim_ok"
    good_dir.mkdir()
    (good_dir / "x.txt").write_text("hi", encoding="utf-8")
    safe_rmtree(good_dir)
    assert not good_dir.exists()


def test_holdout_firewall_no_syscallbench_in_data_collection() -> None:
    root = Path(__file__).resolve().parents[1] / "scripts" / "data_collection"
    for path in root.rglob("*"):
        if path.is_file() and path.suffix in {".py", ".cs", ".csproj"}:
            text = path.read_text(encoding="utf-8", errors="replace")
            assert "SyscallBench" not in text, f"Firewall violation in {path}"
            assert "benchmarks.scenarios" not in text, f"Import violation in {path}"


def test_prune_broken_malware_dry_run_and_apply(tmp_path: Path) -> None:
    mal = tmp_path / "malware"
    mal.mkdir()
    broken = mal / "broken.jsonl"
    broken.write_text('{"EventType": "FileIOCreate"}\n', encoding="utf-8")
    good = mal / "good.jsonl"
    good.write_text('{"EventType": "ProcessStart"}\n', encoding="utf-8")

    assert find_broken_malware_traces(mal) == [broken]
    assert prune_main(["--malware-dir", str(mal)]) == 0
    assert broken.exists()
    assert prune_main(["--malware-dir", str(mal), "--apply"]) == 0
    assert not broken.exists()
    assert good.exists()
