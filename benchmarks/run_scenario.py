from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from benchmarks.scenarios.models import ScenarioResult
from benchmarks.scenarios.registry import all_scenarios, get_scenario
from benchmarks.scenarios.sandbox import SandboxManager


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run safe Syscall AI benchmark scenarios"
    )
    parser.add_argument("--list", action="store_true", help="List registered scenarios")
    parser.add_argument("--scenario", help="Scenario ID to run")
    parser.add_argument(
        "--category",
        choices=["malware", "benign", "boundary", "all"],
        help="Run all scenarios from a category",
    )
    parser.add_argument("--cooldown", type=float, default=3.0)
    parser.add_argument("--sandbox-dir", type=Path)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--cleanup-only", action="store_true")
    parser.add_argument("--no-cleanup", action="store_true")
    parser.add_argument("--output-json", type=Path)
    return parser


def _default_sandbox() -> Path:
    return (
        Path(r"C:\BenchSandbox")
        if os.name == "nt"
        else Path(tempfile.gettempdir()) / "bench_sandbox"
    )


def _print_list() -> None:
    for scenario in all_scenarios():
        metadata = scenario.metadata
        techniques = ",".join(metadata.mitre_techniques) or "-"
        horizon = (
            "-"
            if metadata.expected_horizon is None
            else f"{metadata.expected_horizon:.1f}s"
        )
        print(f"{metadata.scenario_id}\t{metadata.category}\t{techniques}\t{horizon}")


def _select_scenarios(args: argparse.Namespace) -> list:
    if args.scenario:
        return [get_scenario(args.scenario)]
    if args.category:
        return [
            scenario
            for scenario in all_scenarios()
            if args.category == "all" or scenario.metadata.category == args.category
        ]
    raise SystemExit("Specify --scenario, --category, --list, or --cleanup-only")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.list:
        _print_list()
        return 0

    sandbox_dir = args.sandbox_dir
    if args.cleanup_only:
        SandboxManager(
            sandbox_dir or _default_sandbox(), dry_run=args.dry_run
        ).cleanup()
        return 0

    results: list[ScenarioResult] = []
    selected = _select_scenarios(args)
    for index, scenario in enumerate(selected):
        scenario_root = (
            sandbox_dir / scenario.metadata.scenario_id
            if sandbox_dir is not None
            else scenario.default_sandbox_dir()
        )
        scenario.setup(scenario_root)
        try:
            result = scenario.execute(scenario_root, args.dry_run)
            results.append(result)
            print(json.dumps(result.to_dict(), ensure_ascii=False))
        finally:
            if not args.no_cleanup:
                scenario.cleanup(scenario_root)
        if index + 1 < len(selected):
            time.sleep(max(0.0, args.cooldown))

    if args.output_json:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(
            json.dumps([result.to_dict() for result in results], indent=2),
            encoding="utf-8",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
