from __future__ import annotations

import argparse
import json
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
    manager = SandboxManager(args.sandbox_dir)
    metrics = scenario.run_actions(manager)
    args.result_file.write_text(json.dumps(metrics), encoding="utf-8")


if __name__ == "__main__":
    main()
