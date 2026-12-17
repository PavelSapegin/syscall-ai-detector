"""CLI entry point for Stage 3 offline benchmark report generation."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from benchmarks.reporting.charts import generate_all_charts
from benchmarks.reporting.markdown_builder import (
    build_markdown_report,
    write_summary_json,
)
from benchmarks.reporting.metrics import analyze_run


def build_parser() -> argparse.ArgumentParser:
    """Create argument parser for generate_report CLI."""
    parser = argparse.ArgumentParser(
        description="Generate Stage 3 benchmark report, charts, and summary.json"
    )
    parser.add_argument(
        "run_dir",
        nargs="?",
        type=Path,
        default=None,
        help=(
            "Path to benchmark run directory (e.g. out/benchmarks/run_YYYYMMDD_HHMMSS)"
        ),
    )
    parser.add_argument(
        "--run-dir",
        dest="run_dir_opt",
        type=Path,
        default=None,
        help="Optional explicit path to benchmark run directory",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Directory to write report, summary.json, and charts (default: run_dir)",
    )
    parser.add_argument(
        "--no-charts",
        action="store_true",
        help="Skip PNG chart generation",
    )
    return parser


def _find_latest_run_dir(base_dir: Path = Path("out/benchmarks")) -> Path | None:
    if not base_dir.exists():
        return None
    candidates = sorted(
        (p for p in base_dir.iterdir() if p.is_dir() and p.name.startswith("run_")),
        key=lambda p: p.name,
        reverse=True,
    )
    return candidates[0] if candidates else None


def _fmt(value: Any, decimals: int = 2, suffix: str = "") -> str:
    if value is None or not isinstance(value, (int, float)):
        return "n/a"
    return f"{value:.{decimals}f}{suffix}"


def main(argv: list[str] | None = None) -> int:
    """Run Stage 3 analysis and generate report artifacts."""
    args = build_parser().parse_args(argv)
    run_dir: Path | None = args.run_dir_opt or args.run_dir
    if run_dir is None:
        run_dir = _find_latest_run_dir()
    if run_dir is None or not run_dir.exists():
        raise SystemExit(
            "Benchmark run directory not found. Pass run_dir explicitly or "
            "ensure out/benchmarks/run_* exists."
        )

    output_dir = args.output_dir or run_dir
    output_dir.mkdir(parents=True, exist_ok=True)

    summary = analyze_run(run_dir)
    charts = {} if args.no_charts else generate_all_charts(summary, output_dir)
    summary_path = write_summary_json(summary, output_dir / "summary.json")
    report_path = build_markdown_report(
        summary, charts, output_dir / "system_benchmark_report.md"
    )

    macro = (summary.get("system_overhead") or {}).get("macro_workload") or {}
    slowdown = macro.get("slowdown_p50_pct")
    overall = (summary.get("scenarios") or {}).get("overall") or {}
    ttn_p50 = overall.get("malware_ttn_p50_sec")
    det_rate = overall.get("detection_rate_pct")
    fp_benign = overall.get("benign_fp") or 0
    fp_workload = ((summary.get("system_overhead") or {}).get("audit") or {}).get(
        "malicious_fp_count"
    ) or 0
    total_fp = int(fp_benign) + int(fp_workload)

    print(
        f"Summary: slowdown_p50={_fmt(slowdown, 2, '%')}, "
        f"malware_ttn_p50={_fmt(ttn_p50, 2, 's')}, "
        f"detection_rate={_fmt(det_rate, 1, '%')}, "
        f"fp_count={total_fp}"
    )
    print(f"Report: {report_path}")
    print(f"Summary JSON: {summary_path}")
    if charts:
        print(f"Charts ({len(charts)}): {', '.join(charts.values())}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
