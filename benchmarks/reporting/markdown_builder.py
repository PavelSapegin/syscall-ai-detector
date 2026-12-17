"""Markdown report and summary.json builder for Stage 3 benchmarks."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from benchmarks.reporting.metrics import sanitize_json


def _fmt_num(value: Any, decimals: int = 2, suffix: str = "") -> str:
    if value is None or not isinstance(value, (int, float)):
        return "—"
    return f"{value:.{decimals}f}{suffix}"


def _fmt_int(value: Any) -> str:
    if value is None or not isinstance(value, (int, float)):
        return "—"
    return str(int(value))


def _fmt_horizon_dist(dist: dict[str, int]) -> str:
    if not dist:
        return "—"
    total = sum(dist.values())
    parts = [f"{k} ({v}/{total})" for k, v in sorted(dist.items())]
    return ", ".join(parts)


def _format_impact(scenario: dict[str, Any]) -> str:
    sid = scenario.get("scenario_id")
    imp = scenario.get("impact_metrics") or {}
    if not imp:
        return "—"
    if sid == "S4_ransomware_sim":
        sr = imp.get("saved_ratio_pct") or {}
        saved_mean = sr.get("mean") if sr.get("mean") is not None else sr.get("p50")
        saved_std = sr.get("std")
        enc = (imp.get("files_encrypted") or {}).get("p50")
        saved = (imp.get("files_saved") or {}).get("p50")
        if saved_mean is not None and saved_std is not None:
            saved_str = f"saved={_fmt_num(saved_mean, 1)} ± {_fmt_num(saved_std, 1)}%"
        else:
            saved_str = f"saved={_fmt_num(saved_mean, 1, '%')}"
        return f"{saved_str} (enc={_fmt_num(enc, 0)}, saved={_fmt_num(saved, 0)})"
    parts: list[str] = []
    for key, val in list(imp.items())[:3]:
        if isinstance(val, dict) and "p50" in val and val["p50"] is not None:
            parts.append(f"{key}={_fmt_num(val['p50'], 1)}")
        elif isinstance(val, dict) and "true_count" in val:
            parts.append(f"{key}={val['true_count']}/{val['total']}")
    return ", ".join(parts) if parts else "—"


def write_summary_json(summary: dict[str, Any], out_path: Path) -> Path:
    """Write sanitized summary.json to out_path."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    clean = sanitize_json(summary)
    out_path.write_text(
        json.dumps(clean, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return out_path


def build_markdown_report(
    summary: dict[str, Any],
    charts: dict[str, str],
    out_path: Path,
) -> Path:
    """Build system_benchmark_report.md with 5 structured sections."""
    lines: list[str] = []
    env = summary.get("env_info") or {}
    thresholds = summary.get("thresholds") or {}
    warmups = summary.get("warmups_discarded") or {}

    lines.append("# Итоговый отчёт системных бенчмарков Syscall AI Detector")
    lines.append("")
    lines.append(f"- **Директория прогона:** `{summary.get('run_name', 'unknown')}`")
    lines.append(
        f"- **Отброшено прогревочных прогонов (`is_warmup=true`):** "
        f"{warmups.get('total', 0)} "
        f"(baseline={warmups.get('baseline_macro', 0)}, "
        f"overhead={warmups.get('overhead_macro', 0)}, "
        f"scenarios={warmups.get('scenarios', 0)})"
    )
    lines.append("")

    # 1. Паспорт тестового стенда
    lines.append("## 1. Паспорт тестового стенда")
    lines.append("")
    lines.append("| Параметр | Значение |")
    lines.append("|---|---|")
    lines.append(f"| ОС | `{env.get('os', '—')}` |")
    lines.append(
        f"| CPU (логических / физических) | "
        f"{env.get('logical_cpu_count', '—')} / "
        f"{env.get('physical_cpu_count', '—')} |"
    )
    lines.append(f"| RAM | {_fmt_num(env.get('ram_total_mb'), 0, ' МБ')} |")
    lines.append(f"| Python | `{env.get('python', '—')}` |")
    lines.append(f"| Git Commit | `{env.get('git_commit') or '—'}` |")
    thresh_str = (
        ", ".join(f"{k}: `{v:.4f}`" for k, v in sorted(thresholds.items()))
        if thresholds
        else "—"
    )
    lines.append(f"| Калиброванные пороги $T^*$ | {thresh_str} |")
    lines.append(f"| Аргументы запуска | `{json.dumps(env.get('cli_args', {}))}` |")
    lines.append("")

    # 2. Накладные расходы и влияние на ОС
    lines.append("## 2. Накладные расходы и влияние на ОС (`baseline` vs `overhead`)")
    lines.append("")
    overhead = summary.get("system_overhead") or {}
    if not overhead.get("available"):
        lines.append("_Данные фаз `baseline` и `overhead` отсутствуют._")
        lines.append("")
    else:
        idle = overhead.get("idle") or {}
        base_idle = idle.get("baseline") or {}
        over_idle = idle.get("overhead") or {}
        delta_p50 = idle.get("delta_p50") or {}

        lines.append("### Режим простоя (Idle)")
        lines.append("")
        lines.append(
            "| Метрика | Baseline (p50 / p95) | Overhead (p50 / p95) | Δ p50 |"
        )
        lines.append("|---|---|---|---|")
        for label, key, unit in (
            ("Система CPU (%)", "sys_cpu_pct", "%"),
            ("Система RAM (МБ)", "sys_ram_used_mb", " МБ"),
            ("Система Disk Write (МБ/с)", "sys_disk_write_mb_s", " МБ/с"),
        ):
            bs = base_idle.get(key) or {}
            os_ = over_idle.get(key) or {}
            lines.append(
                f"| {label} | "
                f"{_fmt_num(bs.get('p50'), 2, unit)} / "
                f"{_fmt_num(bs.get('p95'), 2, unit)} | "
                f"{_fmt_num(os_.get('p50'), 2, unit)} / "
                f"{_fmt_num(os_.get('p95'), 2, unit)} | "
                f"{_fmt_num(delta_p50.get(key), 2, unit)} |"
            )
        lines.append("")

        mon = over_idle.get("monitor") or {}
        orch = over_idle.get("orchestrator") or {}
        lines.append(
            f"- **SyscallMonitor.exe (Idle p50 / p95):** "
            f"CPU={_fmt_num((mon.get('cpu_pct_norm') or {}).get('p50'), 2, '%')} / "
            f"{_fmt_num((mon.get('cpu_pct_norm') or {}).get('p95'), 2, '%')} "
            f"(mean={_fmt_num((mon.get('cpu_pct_norm') or {}).get('mean'), 2, '%')}), "
            f"RAM={_fmt_num((mon.get('ram_rss_mb') or {}).get('p50'), 1, ' МБ')} / "
            f"{_fmt_num((mon.get('ram_rss_mb') or {}).get('p95'), 1, ' МБ')}"
        )
        lines.append(
            f"- **Orchestrator python (Idle p50 / p95):** "
            f"CPU={_fmt_num((orch.get('cpu_pct_norm') or {}).get('p50'), 2, '%')} / "
            f"{_fmt_num((orch.get('cpu_pct_norm') or {}).get('p95'), 2, '%')} "
            f"(mean={_fmt_num((orch.get('cpu_pct_norm') or {}).get('mean'), 2, '%')}), "
            f"RAM={_fmt_num((orch.get('ram_rss_mb') or {}).get('p50'), 1, ' МБ')} / "
            f"{_fmt_num((orch.get('ram_rss_mb') or {}).get('p95'), 1, ' МБ')}"
        )
        active_proc = (summary.get("scenarios") or {}).get(
            "active_process_resources"
        ) or {}
        if active_proc.get("available"):
            am_cpu = active_proc.get("monitor_cpu_pct_norm") or {}
            am_ram = active_proc.get("monitor_ram_rss_mb") or {}
            ao_cpu = active_proc.get("orchestrator_cpu_pct_norm") or {}
            ao_ram = active_proc.get("orchestrator_ram_rss_mb") or {}
            lines.append(
                f"- **SyscallMonitor.exe (Active scenarios p50 / p95):** "
                f"CPU={_fmt_num(am_cpu.get('p50'), 2, '%')} / "
                f"{_fmt_num(am_cpu.get('p95'), 2, '%')} "
                f"(mean={_fmt_num(am_cpu.get('mean'), 2, '%')}), "
                f"RAM={_fmt_num(am_ram.get('p50'), 1, ' МБ')} / "
                f"{_fmt_num(am_ram.get('p95'), 1, ' МБ')}"
            )
            lines.append(
                f"- **Orchestrator python (Active scenarios p50 / p95):** "
                f"CPU={_fmt_num(ao_cpu.get('p50'), 2, '%')} / "
                f"{_fmt_num(ao_cpu.get('p95'), 2, '%')} "
                f"(mean={_fmt_num(ao_cpu.get('mean'), 2, '%')}), "
                f"RAM={_fmt_num(ao_ram.get('p50'), 1, ' МБ')} / "
                f"{_fmt_num(ao_ram.get('p95'), 1, ' МБ')}"
            )
        lines.append("")

        macro = overhead.get("macro_workload") or {}
        if macro.get("available"):
            bd = macro.get("baseline_durations") or {}
            od = macro.get("overhead_durations") or {}
            lines.append("### Нагрузочное тестирование (MacroWorkload)")
            lines.append("")
            lines.append(
                "| Фаза | N | Min | Медиана (p50) | Среднее | "
                "СКО (std) | Max | Замедление |"
            )
            lines.append("|---|---|---|---|---|---|---|---|")
            lines.append(
                f"| Baseline | {_fmt_int(bd.get('n'))} | "
                f"{_fmt_num(bd.get('min'), 3, ' с')} | "
                f"{_fmt_num(bd.get('p50'), 3, ' с')} | "
                f"{_fmt_num(bd.get('mean'), 3, ' с')} | "
                f"{_fmt_num(bd.get('std'), 3, ' с')} | "
                f"{_fmt_num(bd.get('max'), 3, ' с')} | — |"
            )
            lines.append(
                f"| Overhead | {_fmt_int(od.get('n'))} | "
                f"{_fmt_num(od.get('min'), 3, ' с')} | "
                f"{_fmt_num(od.get('p50'), 3, ' с')} | "
                f"{_fmt_num(od.get('mean'), 3, ' с')} | "
                f"{_fmt_num(od.get('std'), 3, ' с')} | "
                f"{_fmt_num(od.get('max'), 3, ' с')} | "
                f"p50: {_fmt_num(macro.get('slowdown_p50_pct'), 2, '%')} / "
                f"mean: {_fmt_num(macro.get('slowdown_mean_pct'), 2, '%')} |"
            )
            lines.append("")

        traces_stats = overhead.get("traces_stats") or {}
        if traces_stats:
            lines.append(
                f"- **Поток ETW-событий (overhead):** "
                f"объём={_fmt_num(traces_stats.get('size_mb'), 2, ' МБ')}, "
                f"скорость="
                f"{_fmt_num(traces_stats.get('avg_write_mb_min'), 2, ' МБ/мин')}, "
                f"средний EPS={_fmt_num(traces_stats.get('avg_eps'), 1)}"
            )

        audit = overhead.get("audit") or {}
        if not audit.get("available"):
            lines.append(
                "- **Проверка FP под нагрузкой (`overhead/audit.jsonl`):** "
                "данные аудита отсутствуют"
            )
        elif (audit.get("total_evaluations") or 0) == 0:
            lines.append(
                "- **Проверка FP под нагрузкой (`overhead/audit.jsonl`):** "
                "всего оценок=0 (ни один процесс не достиг первого горизонта)"
            )
        else:
            lines.append(
                f"- **Проверка FP под нагрузкой (`overhead/audit.jsonl`):** "
                f"всего оценок={audit.get('total_evaluations', 0)}, "
                f"BENIGN={audit.get('benign_count', 0)}, "
                f"MALICIOUS (FP)={audit.get('malicious_fp_count', 0)}"
            )
        lines.append("")

        if "overhead_comparison" in charts:
            lines.append(
                f"![Сравнение накладных расходов]({charts['overhead_comparison']})"
            )
            lines.append("")

    ram_stab = (summary.get("scenarios") or {}).get("ram_stability") or {}
    if ram_stab.get("available"):
        orch_r = ram_stab.get("orchestrator") or {}
        mon_r = ram_stab.get("monitor") or {}
        lines.append("### Стабильность памяти в фазе сценариев")
        lines.append("")
        lines.append(
            f"- **Orchestrator (python):** "
            f"start={_fmt_num(orch_r.get('initial_mb'), 1, ' МБ')}, "
            f"end={_fmt_num(orch_r.get('final_mb'), 1, ' МБ')}, "
            f"peak={_fmt_num(orch_r.get('peak_mb'), 1, ' МБ')}, "
            f"Δ={_fmt_num(orch_r.get('delta_mb'), 2, ' МБ')}, "
            f"тренд={_fmt_num(orch_r.get('trend_mb_per_min'), 3, ' МБ/мин')}"
        )
        lines.append(
            f"- **SyscallMonitor.exe:** "
            f"start={_fmt_num(mon_r.get('initial_mb'), 1, ' МБ')}, "
            f"end={_fmt_num(mon_r.get('final_mb'), 1, ' МБ')}, "
            f"peak={_fmt_num(mon_r.get('peak_mb'), 1, ' МБ')}, "
            f"Δ={_fmt_num(mon_r.get('delta_mb'), 2, ' МБ')}, "
            f"тренд={_fmt_num(mon_r.get('trend_mb_per_min'), 3, ' МБ/мин')}"
        )
        lines.append("")
        if "ram_stability" in charts:
            lines.append(f"![Стабильность памяти]({charts['ram_stability']})")
            lines.append("")

    # 3. Разбивка задержки детекции и реагирования
    lines.append("## 3. Разбивка задержки детекции и реагирования")
    lines.append("")
    lb = (summary.get("scenarios") or {}).get("latency_breakdown") or {}
    if not lb.get("available"):
        lines.append("_Сработавшие детекции `MALICIOUS` отсутствуют._")
        lines.append("")
    else:
        lines.append(
            f"Агрегировано по **{lb.get('n_detections', 0)}** зачётным детекциям:"
        )
        lines.append("")
        lines.append("| Этап | p50 (медиана) | p95 | Mean | СКО (std) | Max |")
        lines.append("|---|---|---|---|---|---|")
        stage_rows = (
            ("Scheduling Jitter (мс)", "scheduling_jitter_ms", 2),
            ("Tree Hunt (мс)", "hunt_ms", 2),
            ("Feature Extraction (мс)", "features_ms", 2),
            ("XGBoost Inference (мс)", "inference_ms", 2),
            ("Response Kill (мс)", "kill_ms", 2),
            ("Total Eval Internal (мс)", "total_eval_ms", 2),
            ("External TTN (с)", "external_ttn_sec", 3),
            ("Задержка сверх рубежа (мс)", "overhead_over_horizon_ms", 1),
            ("Внешний хвост реакции (мс)", "external_kill_tail_ms", 1),
        )
        for title, key, dec in stage_rows:
            st = lb.get(key) or {}
            std_str = "—" if key == "external_ttn_sec" else _fmt_num(st.get("std"), dec)
            lines.append(
                f"| {title} | {_fmt_num(st.get('p50'), dec)} | "
                f"{_fmt_num(st.get('p95'), dec)} | "
                f"{_fmt_num(st.get('mean'), dec)} | "
                f"{std_str} | "
                f"{_fmt_num(st.get('max'), dec)} |"
            )
        lines.append("")
        if "latency_breakdown" in charts:
            lines.append(f"![Разбивка задержек]({charts['latency_breakdown']})")
            lines.append("")

    # 4. Матрица проверки сценариев MITRE ATT&CK
    lines.append("## 4. Матрица проверки сценариев MITRE ATT&CK")
    lines.append("")
    scenarios_list = (summary.get("scenarios") or {}).get("scenarios") or []
    if not scenarios_list:
        lines.append("_Данные сценариев отсутствуют._")
        lines.append("")
    else:
        lines.append(
            "| ID | Категория | MITRE | Ожид. рубеж | Факт. рубежи | "
            "Результат | TTN min / p50 / max (с) | TTN mean ± std (с) | "
            "Чистота дерева | Impact |"
        )
        lines.append("|---|---|---|---|---|---|---|---|---|---|")
        for sc in scenarios_list:
            cat = sc.get("category")
            n_tot = sc.get("total_runs", 0)
            if cat == "malware":
                res_str = (
                    f"{sc.get('blocked_runs', 0)}/{n_tot} "
                    f"({sc.get('rate_pct', 0.0):.0f}%)"
                )
            elif cat == "benign":
                res_str = (
                    f"FP {sc.get('fp_runs', 0)}/{n_tot} "
                    f"({sc.get('rate_pct', 0.0):.0f}%)"
                )
            else:
                res_str = (
                    f"miss {sc.get('missed_runs', 0)}/{n_tot} "
                    f"({sc.get('rate_pct', 0.0):.0f}%)"
                )
            exp_h = sc.get("expected_horizon")
            exp_str = f"{int(exp_h)}s" if isinstance(exp_h, (int, float)) else "—"
            mitre_str = ", ".join(sc.get("mitre_techniques") or []) or "—"
            ttn = sc.get("ttn_sec") or {}
            ttn_str = (
                f"{_fmt_num(ttn.get('min'), 2)} / "
                f"{_fmt_num(ttn.get('p50'), 2)} / "
                f"{_fmt_num(ttn.get('max'), 2)}"
            )
            if ttn.get("mean") is not None and ttn.get("std") is not None:
                ttn_mean_std_str = (
                    f"{_fmt_num(ttn.get('mean'), 2)} ± {_fmt_num(ttn.get('std'), 2)}"
                )
            elif ttn.get("mean") is not None:
                ttn_mean_std_str = _fmt_num(ttn.get("mean"), 2)
            else:
                ttn_mean_std_str = "—"
            clean_str = (
                f"{sc.get('clean_tree_runs', 0)}/{n_tot} "
                f"({sc.get('clean_tree_pct', 0.0):.0f}%)"
            )
            lines.append(
                f"| `{sc.get('scenario_id')}` | {cat} | {mitre_str} | {exp_str} | "
                f"{_fmt_horizon_dist(sc.get('horizon_distribution') or {})} | "
                f"{res_str} | {ttn_str} | {ttn_mean_std_str} | "
                f"{clean_str} | {_format_impact(sc)} |"
            )
        lines.append("")
        if "scenarios_ttn_and_damage" in charts:
            lines.append(
                f"![TTN и Damage Containment]({charts['scenarios_ttn_and_damage']})"
            )
            lines.append("")

    # 5. Разбор аномалий
    lines.append("## 5. Разбор аномалий")
    lines.append("")
    anomalies = summary.get("anomalies") or []
    if not anomalies:
        lines.append(
            "- **Аномалии:** не обнаружено (0 пропусков malware, "
            "0 ложных срабатываний, "
            "все деревья процессов зачищены корректно, сдвигов рубежей нет)."
        )
    else:
        lines.append(f"- **Обнаружено аномалий:** {len(anomalies)}")
        lines.append("")
        for idx, anom in enumerate(anomalies, start=1):
            lines.append(
                f"  {idx}. **[{anom.get('anomaly_type')}]** "
                f"scenario=`{anom.get('scenario_id')}`, "
                f"run=`{anom.get('run_index')}`, "
                f"horizon=`{anom.get('horizon_s')}`, "
                f"proba=`{anom.get('probability')}`, "
                f"thresh=`{anom.get('threshold')}`, "
                f"pids=`{anom.get('pids')}` — {anom.get('details')}"
            )
    lines.append("")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines), encoding="utf-8")
    return out_path
