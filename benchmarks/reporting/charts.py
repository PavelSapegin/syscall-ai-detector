"""Matplotlib/Seaborn chart generation for Stage 3 benchmark reports."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
import numpy as np
import seaborn as sns


def _configure_style() -> None:
    sns.set_theme(style="whitegrid")
    plt.rcParams.update(
        {
            "pdf.fonttype": 42,
            "font.size": 11.5,
            "axes.titlesize": 13.5,
            "axes.labelsize": 11.5,
            "xtick.labelsize": 10.5,
            "ytick.labelsize": 10.5,
            "legend.fontsize": 10.0,
            "figure.titlesize": 14.5,
        }
    )


def _fmt_num(val: float, decimals: int, *, signed: bool = False) -> str:
    """Format a float with Russian decimal comma."""
    fmt = f"{{:{'+' if signed else ''}.{decimals}f}}"
    return fmt.format(val).replace(".", ",")


def _save_fig(fig: plt.Figure, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path, dpi=300, bbox_inches="tight", pad_inches=0.12)
    plt.close(fig)


def generate_overhead_chart(summary: dict[str, Any], out_path: Path) -> bool:
    """Generate overhead_comparison.png if baseline/overhead data is available."""
    overhead = summary.get("system_overhead") or {}
    if not overhead.get("available"):
        return False

    macro = overhead.get("macro_workload") or {}
    idle = overhead.get("idle") or {}
    over_idle = idle.get("overhead") or {}
    has_macro = bool(macro.get("available"))
    has_idle = bool(over_idle.get("available"))
    if not has_macro and not has_idle:
        return False

    _configure_style()
    fig, axes = plt.subplots(1, 3, figsize=(13.0, 4.4))
    ax_macro, ax_cpu, ax_ram = axes

    # Panel A: MacroWorkload duration (Baseline vs Active)
    if has_macro:
        base_d = macro.get("baseline_durations") or {}
        over_d = macro.get("overhead_durations") or {}
        labels: list[str] = []
        medians: list[float] = []
        low_err: list[float] = []
        high_err: list[float] = []
        colors: list[str] = []
        for label, stats, color in (
            ("Без детектора", base_d, "#4C72B0"),
            ("С детектором", over_d, "#DD8452"),
        ):
            p50 = stats.get("p50")
            if p50 is not None:
                p50_f = float(p50)
                raw_min = stats.get("min")
                raw_max = stats.get("max")
                mn = float(raw_min) if raw_min is not None else p50_f
                mx = float(raw_max) if raw_max is not None else p50_f
                labels.append(label)
                medians.append(p50_f)
                low_err.append(max(0.0, p50_f - mn))
                high_err.append(max(0.0, mx - p50_f))
                colors.append(color)
        if labels:
            x = np.arange(len(labels))
            bars = ax_macro.bar(
                x,
                medians,
                yerr=[low_err, high_err],
                capsize=5,
                color=colors,
                width=0.52,
            )
            ax_macro.set_xticks(x)
            ax_macro.set_xticklabels(labels)
            max_top = max(
                (m + h for m, h in zip(medians, high_err, strict=True)), default=1.0
            )
            y_pad = max(0.2, max_top * 0.05)
            ax_macro.set_ylim(0, max_top + y_pad * 3.0)
            for bar, med, hi in zip(bars, medians, high_err, strict=True):
                ax_macro.text(
                    bar.get_x() + bar.get_width() / 2.0,
                    med + hi + y_pad * 0.4,
                    f"{_fmt_num(med, 2)} с",
                    ha="center",
                    va="bottom",
                    fontsize=10.5,
                    fontweight="bold",
                )
            slowdown = macro.get("slowdown_p50_pct")
            if slowdown is not None:
                slowdown_txt = _fmt_num(float(slowdown), 2, signed=True)
                ax_macro.set_title(f"MacroWorkload (медиана, {slowdown_txt}%)")
            else:
                ax_macro.set_title("MacroWorkload (время выполнения)")
            ax_macro.set_ylabel("Время, с")
        else:
            ax_macro.set_title("MacroWorkload (нет данных)")
    else:
        ax_macro.set_title("MacroWorkload (нет данных)")
        ax_macro.axis("off")

    # Panel B: CPU (%_norm, mean) & Panel C: RAM (MB, p50) for Monitor vs Orchestrator
    mon_idle_cpu = ((over_idle.get("monitor") or {}).get("cpu_pct_norm") or {}).get(
        "mean"
    ) or 0.0
    orch_idle_cpu = (
        (over_idle.get("orchestrator") or {}).get("cpu_pct_norm") or {}
    ).get("mean") or 0.0
    mon_idle_ram = ((over_idle.get("monitor") or {}).get("ram_rss_mb") or {}).get(
        "p50"
    ) or 0.0
    orch_idle_ram = ((over_idle.get("orchestrator") or {}).get("ram_rss_mb") or {}).get(
        "p50"
    ) or 0.0

    scen_proc = (summary.get("scenarios") or {}).get("active_process_resources") or {}
    macro_proc = macro.get("overhead_process_resources") or {}
    active_proc = scen_proc if scen_proc.get("available") else macro_proc
    has_active_proc = bool(active_proc.get("available"))

    groups = ["Простой"]
    mon_cpu_vals = [float(mon_idle_cpu)]
    orch_cpu_vals = [float(orch_idle_cpu)]
    mon_ram_vals = [float(mon_idle_ram)]
    orch_ram_vals = [float(orch_idle_ram)]

    if has_active_proc:
        groups.append("Нагрузка")
        mon_cpu_vals.append(
            float((active_proc.get("monitor_cpu_pct_norm") or {}).get("mean") or 0.0)
        )
        orch_cpu_vals.append(
            float(
                (active_proc.get("orchestrator_cpu_pct_norm") or {}).get("mean") or 0.0
            )
        )
        mon_ram_vals.append(
            float((active_proc.get("monitor_ram_rss_mb") or {}).get("p50") or 0.0)
        )
        orch_ram_vals.append(
            float((active_proc.get("orchestrator_ram_rss_mb") or {}).get("p50") or 0.0)
        )

    gx = np.arange(len(groups))
    width = 0.34
    mon_cpu_bars = ax_cpu.bar(
        gx - width / 2, mon_cpu_vals, width, label="SyscallMonitor.exe", color="#55A868"
    )
    orch_cpu_bars = ax_cpu.bar(
        gx + width / 2,
        orch_cpu_vals,
        width,
        label="Модуль анализа (python)",
        color="#4C72B0",
    )
    max_cpu = max([*mon_cpu_vals, *orch_cpu_vals], default=0.0)
    cpu_top = max(1.0, max_cpu * 1.30)
    ax_cpu.set_ylim(bottom=0, top=cpu_top)
    for bar, val in zip(
        [*mon_cpu_bars, *orch_cpu_bars],
        [*mon_cpu_vals, *orch_cpu_vals],
        strict=True,
    ):
        ax_cpu.text(
            bar.get_x() + bar.get_width() / 2.0,
            val + cpu_top * 0.02,
            f"{_fmt_num(val, 2)}%",
            ha="center",
            va="bottom",
            fontsize=10.0,
            fontweight="bold",
        )
    ax_cpu.set_xticks(gx)
    ax_cpu.set_xticklabels(groups)
    ax_cpu.set_ylabel("Загрузка CPU (средняя, %)")
    ax_cpu.set_title("Потребление CPU детектором")
    ax_cpu.legend(loc="upper left")

    mon_ram_bars = ax_ram.bar(
        gx - width / 2, mon_ram_vals, width, label="SyscallMonitor.exe", color="#55A868"
    )
    orch_ram_bars = ax_ram.bar(
        gx + width / 2,
        orch_ram_vals,
        width,
        label="Модуль анализа (python)",
        color="#4C72B0",
    )
    max_ram = max([*mon_ram_vals, *orch_ram_vals], default=0.0)
    ram_top = max(10.0, max_ram * 1.25)
    ax_ram.set_ylim(bottom=0, top=ram_top)
    for bar, val in zip(
        [*mon_ram_bars, *orch_ram_bars],
        [*mon_ram_vals, *orch_ram_vals],
        strict=True,
    ):
        ax_ram.text(
            bar.get_x() + bar.get_width() / 2.0,
            val + ram_top * 0.02,
            _fmt_num(val, 1),
            ha="center",
            va="bottom",
            fontsize=10.0,
            fontweight="bold",
        )
    ax_ram.set_xticks(gx)
    ax_ram.set_xticklabels(groups)
    ax_ram.set_ylabel("RAM RSS (МБ, p50)")
    ax_ram.set_title("Потребление RAM детектором")
    ax_ram.legend(loc="upper left")

    fig.suptitle("Системные накладные расходы (без детектора и с детектором)", y=1.02)
    fig.tight_layout(w_pad=1.8)
    _save_fig(fig, out_path)
    return True


def generate_latency_chart(summary: dict[str, Any], out_path: Path) -> bool:
    """Generate latency_breakdown.png if detection timings are available."""
    scenarios = summary.get("scenarios") or {}
    lb = scenarios.get("latency_breakdown") or {}
    if not lb.get("available") or not lb.get("n_detections"):
        return False

    _configure_style()
    fig, ax = plt.subplots(figsize=(10.2, 4.6))

    def _stat(key: str, stat: str) -> float:
        val = (lb.get(key) or {}).get(stat)
        return float(val) if val is not None else 0.0

    total_key = (
        "detector_total_ms"
        if (lb.get("detector_total_ms") or {}).get("p50") is not None
        else "total_eval_ms"
    )

    rows = [
        ("Ожидание тика планировщика", "scheduling_jitter_ms"),
        ("Завершение процесса (taskkill)", "kill_ms"),
        ("Извлечение признаков", "features_ms"),
        ("Сбор дерева процессов", "hunt_ms"),  # noqa: RUF001
        ("Инференс XGBoost", "inference_ms"),
        ("Итого (от рубежа до завершения)", total_key),
    ]

    y = np.arange(len(rows))
    bar_h = 0.36
    p50_vals = np.array([_stat(key, "p50") for _, key in rows])
    p95_vals = np.array([_stat(key, "p95") for _, key in rows])

    bars_p50 = ax.barh(
        y - bar_h / 2.0,
        p50_vals,
        height=bar_h,
        label="p50 (медиана)",
        color="#4C72B0",
    )
    bars_p95 = ax.barh(
        y + bar_h / 2.0,
        p95_vals,
        height=bar_h,
        label="p95",
        color="#DD8452",
    )

    max_val = float(max(np.max(p50_vals), np.max(p95_vals), 10.0))
    x_lim = max_val * 1.24
    ax.set_xlim(0, x_lim)
    x_pad = x_lim * 0.012

    for bar, val in zip(bars_p50, p50_vals, strict=True):
        txt = (
            f"{_fmt_num(float(val), 2)} мс"
            if val < 10.0
            else f"{_fmt_num(float(val), 1)} мс"
        )
        ax.text(
            val + x_pad,
            bar.get_y() + bar.get_height() / 2.0,
            txt,
            ha="left",
            va="center",
            fontsize=10.0,
            fontweight="bold",
            color="#2b3e50",
        )
    for bar, val in zip(bars_p95, p95_vals, strict=True):
        txt = (
            f"{_fmt_num(float(val), 2)} мс"
            if val < 10.0
            else f"{_fmt_num(float(val), 1)} мс"
        )
        ax.text(
            val + x_pad,
            bar.get_y() + bar.get_height() / 2.0,
            txt,
            ha="left",
            va="center",
            fontsize=10.0,
            fontweight="bold",
            color="#2b3e50",
        )

    ax.axhline(len(rows) - 1.5, color="gray", linestyle="--", linewidth=0.9, alpha=0.7)
    ax.set_yticks(y)
    ax.set_yticklabels([label for label, _ in rows])
    ax.invert_yaxis()
    ax.set_xlabel("Задержка, мс")
    n_det = int(lb.get("n_detections") or 0)
    ax.set_title(f"Задержка этапов детектора сверх рубежа (p50 и p95, N={n_det})")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.15), ncol=2)
    fig.tight_layout()
    _save_fig(fig, out_path)
    return True


def generate_ram_stability_chart(
    summary: dict[str, Any],
    out_path: Path,
    highlight_intervals: list[tuple[float, float, str]] | None = None,
) -> bool:
    """Generate ram_stability.png if scenarios metrics time series exists."""
    scenarios = summary.get("scenarios") or {}
    ram = scenarios.get("ram_stability") or {}
    series = ram.get("series") or []
    if not ram.get("available") or not series:
        return False

    times = [float(p["elapsed_min"]) for p in series]
    orch = [p.get("orch_ram_rss_mb") for p in series]
    mon = [p.get("mon_ram_rss_mb") for p in series]
    if not any(v is not None for v in orch) and not any(v is not None for v in mon):
        return False

    _configure_style()
    fig, ax = plt.subplots(figsize=(10.2, 4.4))

    intervals = highlight_intervals or ram.get("highlight_intervals") or []
    for start_min, end_min, label in intervals:
        ax.axvspan(
            float(start_min),
            float(end_min),
            color="#DD8452",
            alpha=0.16,
            zorder=0,
        )
        mid_x = (float(start_min) + float(end_min)) / 2.0
        ax.text(
            mid_x,
            0.52,
            label,
            transform=ax.get_xaxis_transform(),
            ha="center",
            va="center",
            fontsize=9.5,
            fontweight="bold",
            color="#8c4a20",
            bbox={
                "boxstyle": "round,pad=0.25",
                "facecolor": "white",
                "edgecolor": "#DD8452",
                "alpha": 0.88,
            },
        )

    orch_pts = [
        (t, float(v)) for t, v in zip(times, orch, strict=True) if v is not None
    ]
    mon_pts = [(t, float(v)) for t, v in zip(times, mon, strict=True) if v is not None]

    if orch_pts:
        tx, ty = zip(*orch_pts, strict=True)
        ax.plot(tx, ty, label="Модуль анализа (python.exe)", color="#4C72B0", lw=2.2)

    if mon_pts:
        mx, my = zip(*mon_pts, strict=True)
        ax.plot(mx, my, label="SyscallMonitor.exe", color="#55A868", lw=2.2)

    orch_delta = (ram.get("orchestrator") or {}).get("delta_mb")
    mon_delta = (ram.get("monitor") or {}).get("delta_mb")
    notes: list[str] = []
    if orch_delta is not None:
        notes.append(
            f"ΔRAM модуля анализа: {_fmt_num(float(orch_delta), 2, signed=True)} МБ"
        )
    if mon_delta is not None:
        notes.append(
            f"ΔRAM SyscallMonitor: {_fmt_num(float(mon_delta), 2, signed=True)} МБ"
        )
    if notes:
        ax.text(
            0.02,
            0.95,
            "\n".join(notes),
            transform=ax.transAxes,
            va="top",
            ha="left",
            bbox={"boxstyle": "round,pad=0.35", "facecolor": "white", "alpha": 0.92},
            fontsize=10.5,
        )

    ax.set_xlabel("Время от старта фазы сценариев, мин")
    ax.set_ylabel("RAM RSS, МБ")
    ax.set_title(
        "Стабильность потребления памяти (модуль анализа и SyscallMonitor)",
        pad=10,
    )
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.18), ncol=2)
    fig.tight_layout()
    _save_fig(fig, out_path)
    return True


def generate_scenarios_chart(summary: dict[str, Any], out_path: Path) -> bool:
    """Generate scenarios_ttn_and_damage.png if scenario runs exist."""
    scenarios_block = summary.get("scenarios") or {}
    scenarios_list = scenarios_block.get("scenarios") or []
    if not scenarios_block.get("available") or not scenarios_list:
        return False

    attack_items = [
        s for s in scenarios_list if s.get("category") in ("malware", "boundary")
    ]
    s4_item = next(
        (s for s in scenarios_list if s.get("scenario_id") == "S4_ransomware_sim"),
        None,
    )
    if not attack_items and s4_item is None:
        return False

    _configure_style()
    fig, (ax_ttn, ax_s4) = plt.subplots(1, 2, figsize=(12.6, 4.6))

    # Panel A: external_ttn_sec for malware and boundary scenarios
    if attack_items:
        y_pos = np.arange(len(attack_items))
        seen_blocked_p50 = False
        seen_missed = False
        max_x = 32.0

        for idx, item in enumerate(attack_items):
            raw_vals = [float(v) for v in (item.get("raw_ttn_sec") or [])]
            p50 = (item.get("ttn_sec") or {}).get("p50")
            n_tot = int(item.get("total_runs") or 0)
            if raw_vals:
                max_x = max(max_x, *raw_vals)
            if p50 is not None:
                max_x = max(max_x, float(p50))

            is_missed = int(item.get("blocked_runs") or 0) == 0
            if is_missed:
                ax_ttn.axhspan(idx - 0.35, idx + 0.35, color="#f0f0f0", zorder=0)
                if p50 is not None:
                    p50_f = float(p50)
                    lbl = (
                        f"Не обнаружен (p50, N={n_tot})"
                        if n_tot > 0
                        else "Не обнаружен (p50)"
                    )
                    ax_ttn.scatter(
                        [p50_f],
                        [idx],
                        color="#555555",
                        marker="X",
                        s=105,
                        zorder=4,
                        label=lbl if not seen_missed else None,
                    )
                    seen_missed = True
                    note = (
                        f"вне окна 30 с (0/{n_tot})"
                        if item.get("category") == "boundary"
                        else f"не обнаружен (0/{n_tot})"
                    )
                    ax_ttn.text(
                        p50_f + 1.0,
                        idx,
                        note,
                        va="center",
                        ha="left",
                        fontsize=10.0,
                        fontweight="bold",
                        color="#333333",
                        bbox={
                            "facecolor": "white",
                            "edgecolor": "none",
                            "alpha": 0.78,
                            "pad": 1.2,
                        },
                    )
            else:
                if p50 is not None:
                    lbl_p50 = (
                        f"Заблокирован (p50, N={n_tot})"
                        if n_tot > 0
                        else "Заблокирован (p50)"
                    )
                    ax_ttn.scatter(
                        [float(p50)],
                        [idx],
                        color="#C44E52",
                        marker="D",
                        s=95,
                        zorder=4,
                        label=lbl_p50 if not seen_blocked_p50 else None,
                    )
                    seen_blocked_p50 = True

        for h_sec, style in ((5.0, "--"), (10.0, "-."), (30.0, ":")):
            ax_ttn.axvline(h_sec, color="gray", linestyle=style, alpha=0.7, lw=1.4)
            ax_ttn.text(
                h_sec,
                1.01,
                f"{int(h_sec)}с",
                transform=ax_ttn.get_xaxis_transform(),
                ha="center",
                va="bottom",
                fontsize=9.5,
                color="dimgray",
            )
        ax_ttn.set_xlim(left=2.5, right=max(48.0, max_x + 13.5))
        ax_ttn.set_yticks(y_pos)
        ax_ttn.set_yticklabels([str(s.get("scenario_id")) for s in attack_items])
        ax_ttn.invert_yaxis()
        ax_ttn.set_xlabel("Время нейтрализации / завершения, с")
        ax_ttn.set_title("Время нейтрализации / завершения (S1–S7)", pad=20)  # noqa: RUF001
        ax_ttn.legend(loc="upper right", fontsize=9.5)
    else:
        ax_ttn.set_title("Нет сценариев атак")
        ax_ttn.axis("off")

    # Panel B: S4 Damage Containment
    if s4_item and s4_item.get("impact_per_run"):
        per_run = s4_item["impact_per_run"]
        run_labels = [f"Прогон {i + 1}" for i in range(len(per_run))]
        saved_pcts: list[float] = []
        enc_pcts: list[float] = []
        for imp in per_run:
            total = float(imp.get("files_total") or 0.0)
            saved = float(imp.get("files_saved") or 0.0)
            enc = float(imp.get("files_encrypted") or 0.0)
            if total > 0:
                s_pct = saved / total * 100.0
                e_pct = enc / total * 100.0
            else:
                s_pct = float(imp.get("saved_ratio_pct") or 0.0)
                e_pct = max(0.0, 100.0 - s_pct)
            saved_pcts.append(s_pct)
            enc_pcts.append(e_pct)

        x = np.arange(len(run_labels))
        ax_s4.bar(x, saved_pcts, label="Спасено (%)", color="#55A868", width=0.55)
        ax_s4.bar(
            x,
            enc_pcts,
            bottom=saved_pcts,
            label="Зашифровано (%)",
            color="#C44E52",
            width=0.55,
        )
        for idx, s_pct in enumerate(saved_pcts):
            ax_s4.text(
                x[idx],
                min(95.0, s_pct / 2.0 + 3.0),
                f"{_fmt_num(s_pct, 1)}%",
                ha="center",
                va="center",
                color="white",
                fontsize=10.0,
                fontweight="bold",
            )
        ax_s4.set_xticks(x)
        ax_s4.set_xticklabels(run_labels)
        ax_s4.set_ylim(0, 118)
        ax_s4.set_ylabel("Доля файлов, %")
        ax_s4.set_title("S4 (шифровальщик): сдерживание ущерба")
        ax_s4.legend(loc="upper center", ncol=2)
    else:
        ax_s4.set_title("S4 (шифровальщик): нет данных")
        ax_s4.axis("off")

    fig.tight_layout(w_pad=2.0)
    _save_fig(fig, out_path)
    return True


def generate_all_charts(summary: dict[str, Any], output_dir: Path) -> dict[str, str]:
    """Generate all applicable charts into output_dir/charts/ and return rel paths."""
    charts_dir = Path(output_dir) / "charts"
    generated: dict[str, str] = {}

    specs = (
        ("overhead_comparison", "overhead_comparison.png", generate_overhead_chart),
        ("latency_breakdown", "latency_breakdown.png", generate_latency_chart),
        ("ram_stability", "ram_stability.png", generate_ram_stability_chart),
        (
            "scenarios_ttn_and_damage",
            "scenarios_ttn_and_damage.png",
            generate_scenarios_chart,
        ),
    )
    for key, filename, fn in specs:
        target = charts_dir / filename
        if fn(summary, target):
            generated[key] = f"charts/{filename}"
    return generated
