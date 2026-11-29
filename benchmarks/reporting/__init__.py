"""Offline analytics, charts, and report generation for Stage 3 benchmarks."""

from benchmarks.reporting.charts import generate_all_charts
from benchmarks.reporting.markdown_builder import (
    build_markdown_report,
    write_summary_json,
)
from benchmarks.reporting.metrics import analyze_run

__all__ = [
    "analyze_run",
    "build_markdown_report",
    "generate_all_charts",
    "write_summary_json",
]
