from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from benchmarks.scenarios.registry import get_scenario
from benchmarks.scenarios.sandbox import SandboxManager


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scenario", required=True)
    parser.add_argument("--sandbox-dir", required=True, type=Path)
    parser.add_argument("--result-file", required=True, type=Path)
    args = parser.parse_args()

    scenario = get_scenario(args.scenario)
    manager = SandboxManager(
        args.sandbox_dir,
        progress_shm_name=os.environ.get("SYSCALL_BENCH_PROGRESS_SHM"),
    )
    try:
        metrics = scenario.run_actions(manager)
        args.result_file.write_text(json.dumps(metrics), encoding="utf-8")
    finally:
        manager.close_progress()


if __name__ == "__main__":
    main()
