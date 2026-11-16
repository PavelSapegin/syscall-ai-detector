"""End-to-end benchmark for syscall-ai-detector.

Measures detection speed, pipeline latency, and cascade detection quality
directly on JSONL traces and feature datasets.
"""

from __future__ import annotations

import os
import sys

# Ensure repository root is on sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import argparse
import json
import logging
import platform
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from src.orchestrator.features_adapter import FeaturesAdapter
from src.orchestrator.inference import InferenceEngine
from src.orchestrator.registry import ProcessRegistry

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(levelname)s - %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("benchmark")


@dataclass
class LatencyStats:
    """Statistical summary of latencies in microseconds."""

    count: int = 0
    min_us: float = 0.0
    mean_us: float = 0.0
    median_us: float = 0.0
    p95_us: float = 0.0
    p99_us: float = 0.0
    max_us: float = 0.0
    ops_per_sec: float = 0.0

    @classmethod
    def from_durations_ns(cls, durations_ns: list[int]) -> LatencyStats:
        if not durations_ns:
            return cls()
        arr = np.array(durations_ns, dtype=np.float64) / 1000.0  # to microseconds
        total_time_s = np.sum(durations_ns) / 1e9
        ops = len(durations_ns) / total_time_s if total_time_s > 0 else 0.0
        return cls(
            count=len(durations_ns),
            min_us=float(np.min(arr)),
            mean_us=float(np.mean(arr)),
            median_us=float(np.median(arr)),
            p95_us=float(np.percentile(arr, 95)),
            p99_us=float(np.percentile(arr, 99)),
            max_us=float(np.max(arr)),
            ops_per_sec=float(ops),
        )


@dataclass
class CascadeSampleVerdict:
    """Outcome of cascade evaluation on a single sample."""

    sample_id: str
    trace_file: str
    label_binary: int
    stopped_at_horizon: float | None
    kill_probability: float
    verdict: str  # "TP", "FP", "TN", "FN"
    effective_ttd_s: float | None
    horizon_probabilities: dict[float, float] = field(default_factory=dict)


@dataclass
class CascadeMetrics:
    """Aggregated detection metrics for a cascade."""

    strategy_name: str
    thresholds: dict[float, float]
    total_samples: int
    total_malware: int
    total_benign: int
    tp_by_horizon: dict[float, int] = field(default_factory=lambda: defaultdict(int))
    fp_by_horizon: dict[float, int] = field(default_factory=lambda: defaultdict(int))
    fn_count: int = 0
    tn_count: int = 0
    total_tp: int = 0
    total_fp: int = 0
    recall: float = 0.0
    precision: float = 0.0
    f1: float = 0.0
    avg_ttd_s: float = 0.0
    verdicts: list[CascadeSampleVerdict] = field(default_factory=list)


def evaluate_cascade(
    oof_dfs: dict[float, pd.DataFrame],
    horizons: list[float],
    thresholds: dict[float, float],
    strategy_name: str = "Калиброванные T* (Честный OOF)",
) -> CascadeMetrics:
    """Evaluates multi-stage cascade on out-of-fold validation predictions."""
    h_primary = horizons[0]
    df_primary = oof_dfs[h_primary]
    total_rows = len(df_primary)

    metrics = CascadeMetrics(
        strategy_name=strategy_name,
        thresholds=thresholds,
        total_samples=total_rows,
        total_malware=0,
        total_benign=0,
    )

    ttd_records: list[float] = []

    for i in range(total_rows):
        row_p = df_primary.iloc[i]
        label = int(row_p["label_binary"])
        sample_id = str(row_p["sample_id"])
        trace_file = str(row_p.get("trace_file", ""))

        if label == 1:
            metrics.total_malware += 1
        else:
            metrics.total_benign += 1

        stopped_at: float | None = None
        final_prob = 0.0
        h_probs: dict[float, float] = {}

        for h in sorted(horizons):
            df_h = oof_dfs.get(h)
            if df_h is None or i >= len(df_h):
                continue
            prob = float(df_h.iloc[i]["pred_proba"])
            h_probs[h] = prob
            final_prob = prob

            thresh = thresholds.get(h, 0.5)
            if prob >= thresh:
                stopped_at = h
                break

        if stopped_at is not None:
            if label == 1:
                verdict = "TP"
                metrics.tp_by_horizon[stopped_at] += 1
                metrics.total_tp += 1
                ttd_records.append(stopped_at)
            else:
                verdict = "FP"
                metrics.fp_by_horizon[stopped_at] += 1
                metrics.total_fp += 1
        else:
            if label == 1:
                verdict = "FN"
                metrics.fn_count += 1
            else:
                verdict = "TN"
                metrics.tn_count += 1

        metrics.verdicts.append(
            CascadeSampleVerdict(
                sample_id=sample_id,
                trace_file=trace_file,
                label_binary=label,
                stopped_at_horizon=stopped_at,
                kill_probability=final_prob,
                verdict=verdict,
                effective_ttd_s=stopped_at,
                horizon_probabilities=h_probs,
            )
        )

    metrics.recall = (
        (metrics.total_tp / metrics.total_malware) if metrics.total_malware > 0 else 0.0
    )
    predicted_positives = metrics.total_tp + metrics.total_fp
    metrics.precision = (
        (metrics.total_tp / predicted_positives) if predicted_positives > 0 else 0.0
    )
    if (metrics.precision + metrics.recall) > 0:
        metrics.f1 = (
            2
            * (metrics.precision * metrics.recall)
            / (metrics.precision + metrics.recall)
        )
    else:
        metrics.f1 = 0.0

    metrics.avg_ttd_s = float(np.mean(ttd_records)) if ttd_records else 0.0
    return metrics


def replay_jsonl_trace_benchmark(
    trace_path: Path,
    adapter: FeaturesAdapter,
    inference: InferenceEngine,
    horizons: list[float],
    max_events: int | None = None,
) -> dict[str, Any]:
    """Streams a real JSONL trace and benchmarks latencies for every stage."""
    json_durations_ns: list[int] = []
    registry_durations_ns: list[int] = []
    tree_hunt_durations_ns: list[int] = []
    features_durations_ns: list[int] = []
    inference_durations_ns: list[int] = []
    e2e_durations_ns: list[int] = []

    reg = ProcessRegistry()
    events_count = 0
    decisions_count = 0
    kills_count = 0

    t_trace_start = time.perf_counter()

    with trace_path.open("r", encoding="utf-8") as f:
        for line in f:
            t0 = time.perf_counter_ns()
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            t_json = time.perf_counter_ns()
            json_durations_ns.append(t_json - t0)

            events_count += 1
            pid = ev.get("ProcessID")
            if pid is None:
                continue

            # 2. Registry ingestion
            t_reg0 = time.perf_counter_ns()
            ts_str = ev.get("Timestamp")
            if ts_str:
                try:
                    current_time = datetime.fromisoformat(ts_str)
                except Exception:
                    current_time = datetime.now()
            else:
                current_time = datetime.now()

            if ev.get("EventType") == "ProcessStart":
                ppid = ev.get("ParentProcessID", 0)
                img = ev.get("ImageFileName", "")
                reg.register_process_start(pid, ppid, img, current_time)
            reg.add_event(pid, ev)
            t_reg1 = time.perf_counter_ns()
            registry_durations_ns.append(t_reg1 - t_reg0)

            # Check candidate roots periodically
            if events_count % 50 == 0:
                roots = reg.get_candidate_roots_for_horizon(horizons[0], current_time)
                for root in roots:
                    t_e2e_0 = time.perf_counter_ns()

                    # Hunt tree
                    t_hunt0 = time.perf_counter_ns()
                    _, subtree_events = reg.hunt_process_tree(root.pid)
                    t_hunt1 = time.perf_counter_ns()
                    tree_hunt_durations_ns.append(t_hunt1 - t_hunt0)

                    if not subtree_events or root.start_time is None:
                        continue

                    # Feature extraction
                    t_feat0 = time.perf_counter_ns()
                    feat_names = (
                        list(inference.model.feature_names)
                        if inference.model.feature_names
                        else None
                    )
                    dmat, _ = adapter.build_feature_matrix(
                        subtree_events,
                        root.start_time,
                        horizons[0],
                        feature_names=feat_names,
                    )
                    t_feat1 = time.perf_counter_ns()
                    features_durations_ns.append(t_feat1 - t_feat0)

                    # Inference
                    t_inf0 = time.perf_counter_ns()
                    _, is_mal = inference.predict(dmat, horizon=horizons[0])
                    t_inf1 = time.perf_counter_ns()
                    inference_durations_ns.append(t_inf1 - t_inf0)

                    t_e2e_1 = time.perf_counter_ns()
                    e2e_durations_ns.append(t_e2e_1 - t_e2e_0)

                    decisions_count += 1
                    if is_mal:
                        kills_count += 1
                        reg.mark_killed({root.pid})
                    else:
                        reg.mark_evaluated(root.pid, horizons[0], is_malicious=False)

            if max_events and events_count >= max_events:
                break

    total_trace_time_s = time.perf_counter() - t_trace_start
    eps = events_count / total_trace_time_s if total_trace_time_s > 0 else 0.0

    return {
        "trace_file": str(trace_path.name),
        "total_events": events_count,
        "total_time_s": total_trace_time_s,
        "events_per_second": eps,
        "decisions_count": decisions_count,
        "kills_count": kills_count,
        "json_parse_stats": LatencyStats.from_durations_ns(json_durations_ns),
        "registry_stats": LatencyStats.from_durations_ns(registry_durations_ns),
        "tree_hunt_stats": LatencyStats.from_durations_ns(tree_hunt_durations_ns),
        "features_stats": LatencyStats.from_durations_ns(features_durations_ns),
        "inference_stats": LatencyStats.from_durations_ns(inference_durations_ns),
        "e2e_stats": LatencyStats.from_durations_ns(e2e_durations_ns),
    }


def generate_markdown_report(
    output_path: Path,
    cascade_results: list[CascadeMetrics],
    replay_results: list[dict[str, Any]],
    horizons: list[float],
) -> None:
    """Generates comprehensive Markdown report of benchmark results."""
    primary = cascade_results[0]
    date_str = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")

    lines: list[str] = [
        "# Syscall AI Detector — Отчет о бенчмаркинге скорости и качества",
        "",
        f"**Дата формирования**: {date_str}  ",
        f"**Платформа**: {platform.system()} {platform.release()} ({platform.machine()})  ",
        f"**Python**: {platform.python_version()}  ",
        f"**Горизонты каскада**: {', '.join(f'{h}s' for h in horizons)}  ",
        "",
        "---",
        "",
        "## 1. Сводные результаты качества обнаружения",
        "",
        "> [!NOTE]",
        "> Оценка качества является **честной Out-Of-Fold (OOF) валидацией**: метрики рассчитаны строго на процессах, которые модель **не видела во время обучения** (GroupKFold по сессиям). Это отражает объективную способность системы выявлять ранее неизвестные угрозы.",
        "",
        "| Метрика | Значение | Описание |",
        "|---|---|---|",
        f"| **Всего уникальных процессов** | `{primary.total_samples}` | Исследованная выборка |",
        f"| **Вредоносных процессов (Malware)** | `{primary.total_malware}` | Истинные угрозы |",
        f"| **Легитимных процессов (Benign)** | `{primary.total_benign}` | Фоновые и пользовательские процессы |",
        f"| **Сквозной Recall (Полнота)** | **`{primary.recall * 100:.2f}%`** | Доля нейтрализованных атак |",
        f"| **Сквозной Precision (Точность)** | **`{primary.precision * 100:.2f}%`** | Доля верных тревог |",
        f"| **Сквозной F1-Score** | **`{primary.f1 * 100:.2f}%`** | Гармоническое среднее |",
        f"| **Ложные тревоги (False Positives)** | **`{primary.total_fp}`** | Ошибочно заблокированные легитимные процессы |",
        f"| **Пропущенные атаки (False Negatives)**| **`{primary.fn_count}`** | Угрозы, не распознанные на 30с |",
        f"| **Средний Time-to-Detect (TTD)** | **`{primary.avg_ttd_s:.2f} с`** | Среднее время жизни угрозы до ликвидации |",
        "",
        "---",
        "",
        "## 2. Воронка каскадной детекции (Cascade Funnel)",
        "",
        "Показывает, на каком временном рубеже система перехватывает атаки:",
        "",
        "| Временной рубеж | Порог $T^*$ | Нейтрализовано Malware | Доля от всех атак | Ложные тревоги (FP) |",
        "|---|---|---|---|---|",
    ]

    cum_mal = 0
    for h in sorted(horizons):
        tp_h = primary.tp_by_horizon[h]
        fp_h = primary.fp_by_horizon[h]
        cum_mal += tp_h
        pct = (
            (tp_h / primary.total_malware * 100.0) if primary.total_malware > 0 else 0.0
        )
        thresh = primary.thresholds.get(h, 0.5)
        lines.append(
            f"| **Рубеж {h:.0f} сек** | `{thresh:.4f}` | **`{tp_h}`** | `{pct:.1f}%` (кумулятивно `{cum_mal / primary.total_malware * 100:.1f}%`) | `{fp_h}` |"
        )

    fn_pct = (
        (primary.fn_count / primary.total_malware * 100.0)
        if primary.total_malware > 0
        else 0.0
    )
    lines.extend(
        [
            f"| **Пропущено (FN)** | — | `{primary.fn_count}` | `{fn_pct:.1f}%` | — |",
            "",
            "> [!TIP]",
            f"> **{primary.tp_by_horizon.get(5.0, 0) / primary.total_malware * 100:.1f}%** атак нейтрализуются уже на **5 секундах**, предотвращая закрепление и шифрование данных в системе до нанесения ущерба.",
            "",
            "---",
            "",
            "## 3. Сравнение стратегий порогов принятия решений",
            "",
            "| Стратегия | Пороги (5s / 10s / 30s) | Recall | Precision | F1-Score | FP Count | Ср. TTD |",
            "|---|---|---|---|---|---|---|",
        ]
    )

    for cm in cascade_results:
        t_str = " / ".join(f"{cm.thresholds.get(h, 0.5):.2f}" for h in horizons)
        lines.append(
            f"| **{cm.strategy_name}** | `{t_str}` | `{cm.recall * 100:.2f}%` | `{cm.precision * 100:.2f}%` | `{cm.f1 * 100:.2f}%` | `{cm.total_fp}` | `{cm.avg_ttd_s:.2f} с` |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 4. Профиль скорости и задержек конвейера (Latency & Throughput)",
            "",
        ]
    )

    if replay_results:
        for r in replay_results:
            lines.extend(
                [
                    f"### Трасса: `{r['trace_file']}` ({r['total_events']:,} событий, `{r['events_per_second']:,.0f}` EPS)",
                    "",
                    "| Узел конвейера | Min | Медиана ($p50$) | $p95$ | $p99$ | Max | Throughput (OPS) |",
                    "|---|---|---|---|---|---|---|",
                ]
            )
            for stage_name, stat_key in [
                ("1. Парсинг JSON-строки", "json_parse_stats"),
                ("2. Реестр процессов (Registry Ingest)", "registry_stats"),
                ("3. Хантинг дерева (Tree Hunt)", "tree_hunt_stats"),
                ("4. Извлечение 90 признаков (Adapter)", "features_stats"),
                ("5. Инференс XGBoost (Predict)", "inference_stats"),
                ("6. Сквозной цикл проверки (E2E Tick)", "e2e_stats"),
            ]:
                st: LatencyStats = r[stat_key]
                if st.count > 0:
                    lines.append(
                        f"| **{stage_name}** | `{st.min_us:.1f} мкс` | **`{st.median_us:.1f} мкс`** | `{st.p95_us:.1f} мкс` | `{st.p99_us:.1f} мкс` | `{st.max_us:.1f} мкс` | `{st.ops_per_sec:,.0f} ops/s` |"
                    )
            lines.append("")
    else:
        lines.extend(
            [
                "_Потоковый прогон JSONL-трасс не выполнялся или файл трассы пуст._",
                "",
            ]
        )

    # Section 5: Missed Threats (FN) Breakdown
    fn_samples = [v for v in primary.verdicts if v.verdict == "FN"]
    lines.extend(
        [
            "---",
            "",
            "## 5. Анализ нераспознанных угроз (False Negatives)",
            "",
        ]
    )

    if fn_samples:
        lines.extend(
            [
                f"Всего пропущено атак: **{len(fn_samples)}**",
                "",
                "| ID сэмпла | Исходный файл трассы | $P(5s)$ | $P(10s)$ | $P(30s)$ |",
                "|---|---|---|---|---|",
            ]
        )
        for v in fn_samples[:20]:
            p5 = f"{v.horizon_probabilities.get(5.0, 0.0):.4f}"
            p10 = f"{v.horizon_probabilities.get(10.0, 0.0):.4f}"
            p30 = f"{v.horizon_probabilities.get(30.0, 0.0):.4f}"
            lines.append(
                f"| `{v.sample_id}` | `{v.trace_file}` | `{p5}` | `{p10}` | `{p30}` |"
            )
        if len(fn_samples) > 20:
            lines.append(f"| ... | _и ещё {len(fn_samples) - 20} сэмплов_ | | | |")
    else:
        lines.append("Все вредоносные образцы успешно распознаны! (0 False Negatives)")

    lines.append("")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines), encoding="utf-8")
    logger.info("Benchmark report written to %s", output_path)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Comprehensive speed and quality benchmark for syscall-ai-detector."
    )
    parser.add_argument(
        "--models-dir",
        type=Path,
        default=Path("out/models"),
        help="Directory containing trained XGBoost models and metrics.",
    )
    parser.add_argument(
        "--traces",
        nargs="*",
        type=Path,
        default=[],
        help="Specific JSONL trace file(s) to replay for latency profiling.",
    )
    parser.add_argument(
        "--traces-dir",
        type=Path,
        default=None,
        help="Directory containing JSONL traces (e.g. data/collected_traces).",
    )
    parser.add_argument(
        "--horizons",
        nargs="+",
        type=float,
        default=[5.0, 10.0, 30.0],
        help="Cascade horizon evaluation milestones.",
    )
    parser.add_argument(
        "--output-report",
        type=Path,
        default=Path("out/benchmark_report.md"),
        help="Output Markdown report path.",
    )
    parser.add_argument(
        "--max-events-per-trace",
        type=int,
        default=10_000,
        help="Maximum events to replay per trace file.",
    )

    args = parser.parse_args()

    # 1. Initialize Inference Engine
    model_paths = {
        h: args.models_dir / f"xgboost_horizon_{int(h)}s.json" for h in args.horizons
    }
    metrics_paths = {
        h: args.models_dir / f"metrics_horizon_{int(h)}s.json" for h in args.horizons
    }
    ref_paths = args.models_dir / "reference_features_horizon_5s.json"

    logger.info("Loading inference engine for horizons: %s", args.horizons)
    inference = InferenceEngine(model_path=model_paths, metrics_path=metrics_paths)
    adapter = FeaturesAdapter(ref_paths)

    # 2. Evaluate Cascade Quality using Out-of-Fold (OOF) validation predictions
    cascade_metrics_list: list[CascadeMetrics] = []
    oof_dfs: dict[float, pd.DataFrame] = {}
    all_oof_exist = True
    for h in args.horizons:
        p = args.models_dir / f"oof_predictions_horizon_{int(h)}s.parquet"
        if p.exists():
            oof_dfs[h] = pd.read_parquet(p)
        else:
            all_oof_exist = False
            break

    if all_oof_exist:
        logger.info(
            "Evaluating honest cascade quality using Out-of-Fold (OOF) "
            "cross-validation predictions across horizons %s...",
            args.horizons,
        )
        thresh_calibrated = {h: inference.thresholds.get(h, 0.5) for h in args.horizons}

        # Strategy 1: Calibrated T*
        m_calibrated = evaluate_cascade(
            oof_dfs,
            args.horizons,
            thresh_calibrated,
            strategy_name="Калиброванные T* (Честный OOF)",
        )
        cascade_metrics_list.append(m_calibrated)
        logger.info(
            "Strategy [Calibrated T* OOF]: Recall=%.2f%%, Precision=%.2f%%, "
            "F1=%.2f%%, FP=%d, FN=%d, TTD=%.2fs",
            m_calibrated.recall * 100,
            m_calibrated.precision * 100,
            m_calibrated.f1 * 100,
            m_calibrated.total_fp,
            m_calibrated.fn_count,
            m_calibrated.avg_ttd_s,
        )

        # Strategy 2: Default 0.5 Threshold
        t_05 = dict.fromkeys(args.horizons, 0.5)
        m_05 = evaluate_cascade(
            oof_dfs,
            args.horizons,
            t_05,
            strategy_name="Порог 0.50 (Стандарт OOF)",
        )
        cascade_metrics_list.append(m_05)

        # Strategy 3: Conservative 0.85 Threshold (Zero-FP bias)
        t_085 = dict.fromkeys(args.horizons, 0.85)
        m_085 = evaluate_cascade(
            oof_dfs,
            args.horizons,
            t_085,
            strategy_name="Порог 0.85 (Консервативный OOF)",
        )
        cascade_metrics_list.append(m_085)
    else:
        logger.warning(
            "Out-of-fold validation predictions (oof_predictions_horizon_*s.parquet) "
            "not found in %s. Run train.py first to generate honest validation metrics.",
            args.models_dir,
        )

    # 3. Replay JSONL Traces for Latency & Throughput Profiling
    replay_results: list[dict[str, Any]] = []
    trace_files: list[Path] = []

    if args.traces:
        for t in args.traces:
            if t.exists():
                trace_files.append(t)
            else:
                logger.warning("Trace file not found: %s", t)
    elif args.traces_dir and args.traces_dir.exists():
        trace_files.extend(sorted(args.traces_dir.rglob("*.jsonl")))
    else:
        default_live_trace = Path("traces.jsonl")
        if default_live_trace.exists():
            trace_files.append(default_live_trace)

    if trace_files:
        logger.info(
            "Found %d trace(s) for replay profiling: %s", len(trace_files), trace_files
        )
        for tf in trace_files:
            logger.info(
                "Replaying %s (up to %d events)...", tf, args.max_events_per_trace
            )
            res = replay_jsonl_trace_benchmark(
                tf,
                adapter,
                inference,
                args.horizons,
                max_events=args.max_events_per_trace,
            )
            replay_results.append(res)
            logger.info(
                "Trace %s: %d events in %.2fs (%.0f EPS), %d checks, %d kills",
                tf.name,
                res["total_events"],
                res["total_time_s"],
                res["events_per_second"],
                res["decisions_count"],
                res["kills_count"],
            )

    # 4. Generate Markdown Report
    if cascade_metrics_list:
        generate_markdown_report(
            args.output_report, cascade_metrics_list, replay_results, args.horizons
        )
        logger.info(
            "Benchmark complete! Full report generated at: %s", args.output_report
        )


if __name__ == "__main__":
    main()
