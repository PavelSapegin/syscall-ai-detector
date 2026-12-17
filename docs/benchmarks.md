# Итоговый отчёт системных бенчмарков Syscall AI Detector

- **Директория прогона:** `run_20261212_235508`
- **Отброшено прогревочных прогонов (`is_warmup=true`):** 3 (baseline=1, overhead=1, scenarios=1)

## 1. Паспорт тестового стенда

| Параметр | Значение |
|---|---|
| ОС | `Windows-11-10.0.26200-SP0` |
| CPU (логических / физических) | 6 / 6 |
| RAM | 8173 МБ |
| Python | `3.14.7` |
| Git Commit | `04ac3af34fbf9a5a81923f39376270d7a784c8b9` |
| Калиброванные пороги $T^*$ | 10s: `0.7621`, 30s: `0.8208`, 5s: `0.6459` |
| Аргументы запуска | `{"phases": ["baseline", "overhead", "scenarios"], "runs": 5, "warmup_runs": 1, "idle_sec": 60.0, "cooldown": 4.0, "scenarios": null, "smoke": false, "monitor_cmd": null, "sandbox_dir": null, "output_dir": "out\\benchmarks", "keep_traces": false, "mock_mode": false, "timer_interval": 0.2}` |

## 2. Накладные расходы и влияние на ОС (`baseline` vs `overhead`)

### Режим простоя (Idle)

| Метрика | Baseline (p50 / p95) | Overhead (p50 / p95) | Δ p50 |
|---|---|---|---|
| Система CPU (%) | 4.10% / 8.80% | 5.40% / 9.74% | 1.30% |
| Система RAM (МБ) | 1626.46 МБ / 1630.05 МБ | 1876.15 МБ / 1888.30 МБ | 249.69 МБ |
| Система Disk Write (МБ/с) | 0.00 МБ/с / 0.13 МБ/с | 0.00 МБ/с / 0.14 МБ/с | 0.00 МБ/с |

- **SyscallMonitor.exe (Idle p50 / p95):** CPU=0.00% / 0.52% (mean=0.11%), RAM=42.7 МБ / 42.9 МБ
- **Orchestrator python (Idle p50 / p95):** CPU=0.00% / 0.52% (mean=0.08%), RAM=165.4 МБ / 165.4 МБ
- **SyscallMonitor.exe (Active scenarios p50 / p95):** CPU=0.00% / 1.03% (mean=0.22%), RAM=50.1 МБ / 59.9 МБ
- **Orchestrator python (Active scenarios p50 / p95):** CPU=0.00% / 16.14% (mean=1.88%), RAM=172.5 МБ / 239.3 МБ

### Нагрузочное тестирование (MacroWorkload)

| Фаза | N | Min | Медиана (p50) | Среднее | СКО (std) | Max | Замедление |
|---|---|---|---|---|---|---|---|
| Baseline | 5 | 14.829 с | 14.941 с | 14.962 с | 0.111 с | 15.134 с | — |
| Overhead | 5 | 15.462 с | 15.512 с | 15.524 с | 0.066 с | 15.615 с | p50: 3.82% / mean: 3.75% |

- **Поток ETW-событий (overhead):** объём=121.89 МБ, скорость=41.24 МБ/мин, средний EPS=3533.5
- **Проверка FP под нагрузкой (`overhead/audit.jsonl`):** всего оценок=3, BENIGN=3, MALICIOUS (FP)=0

![Сравнение накладных расходов](assets/overhead_comparison.png)

### Стабильность памяти в фазе сценариев

- **Orchestrator (python):** start=170.2 МБ, end=239.3 МБ, peak=246.5 МБ, Δ=69.17 МБ, тренд=4.777 МБ/мин
- **SyscallMonitor.exe:** start=49.2 МБ, end=51.1 МБ, peak=75.6 МБ, Δ=1.94 МБ, тренд=0.347 МБ/мин

![Стабильность памяти](assets/ram_stability.png)

## 3. Разбивка задержки детекции и реагирования

Агрегировано по **25** зачётным детекциям:

| Этап | p50 (медиана) | p95 | Mean | СКО (std) | Max |
|---|---|---|---|---|---|
| Scheduling Jitter (мс) | 89.20 | 196.52 | 103.85 | 63.41 | 218.13 |
| Tree Hunt (мс) | 19.35 | 26.76 | 19.71 | 4.66 | 27.42 |
| Feature Extraction (мс) | 25.71 | 33.32 | 25.88 | 4.52 | 35.05 |
| XGBoost Inference (мс) | 0.59 | 0.79 | 0.62 | 0.11 | 0.93 |
| Response Kill (мс) | 51.92 | 69.85 | 55.20 | 9.82 | 88.82 |
| Total Eval Internal (мс) | 102.58 | 131.46 | 103.56 | 14.17 | 141.85 |
| External TTN (с) | 5.356 | 30.257 | 11.269 | — | 30.334 |
| Задержка сверх рубежа (мс) | 225.8 | 332.8 | 242.0 | 67.2 | 340.7 |
| Внешний хвост реакции (мс) | 36.9 | 51.8 | 34.6 | 14.1 | 53.8 |

![Разбивка задержек](assets/latency_breakdown.png)

## 4. Матрица проверки сценариев MITRE ATT&CK

| ID | Категория | MITRE | Ожид. рубеж | Факт. рубежи | Результат | TTN min / p50 / max (с) | TTN mean ± std (с) | Чистота дерева | Impact |
|---|---|---|---|---|---|---|---|---|---|
| `S1_dropper_persistence` | malware | T1059.001, T1059.003, T1105, T1547.001 | 5s | 5s (5/5) | 5/5 (100%) | 5.11 / 5.18 / 5.33 | 5.22 ± 0.10 | 5/5 (100%) | dropped_files_count=0.0, registry_keys_created=1.0, stages_completed=3.0 |
| `S2_delayed_evasion_10s` | malware | T1497.003, T1059.001, T1059.003, T1547.001 | 10s | 10s (5/5) | 5/5 (100%) | 10.18 / 10.23 / 10.28 | 10.23 ± 0.04 | 5/5 (100%) | sleep_sec=6.5, malicious_phase_started=5/5, dropped_files_count=8.0 |
| `S3_delayed_evasion_30s` | malware | T1497.003, T1059.001, T1105, T1547.001 | 30s | 30s (5/5) | 5/5 (100%) | 30.20 / 30.23 / 30.33 | 30.25 ± 0.05 | 5/5 (100%) | sleep_sec=13.0, malicious_phase_started=5/5, dropped_files_count=24.0 |
| `S4_ransomware_sim` | malware | T1486, T1059.001 | 5s | 5s (5/5) | 5/5 (100%) | 5.18 / 5.31 / 5.34 | 5.29 ± 0.06 | 5/5 (100%) | saved=56.8 ± 0.5% (enc=216, saved=284) |
| `S5_tampering_recon` | malware | T1562.001, T1082, T1057, T1087.001 | 5s | — | 0/5 (0%) | 12.18 / 12.21 / 12.23 | 12.21 ± 0.02 | 5/5 (100%) | recon_commands_executed=5.0, tampering_ops_attempted=1.0, recon_report_created=5/5 |
| `S6_orphan_tree` | malware | T1059.003, T1059.001, T1547.001 | 5s | 5s (5/5) | 5/5 (100%) | 5.30 / 5.36 / 5.44 | 5.35 ± 0.06 | 5/5 (100%) | root_exited_early=5/5, orphan_pids_spawned=1.0, dropped_files_count=1.0 |
| `S7_slow_and_low_boundary` | boundary | T1497.003 | — | — | miss 5/5 (100%) | 34.16 / 34.19 / 34.20 | 34.18 ± 0.02 | 5/5 (100%) | sleep_sec=34.0, malicious_phase_completed=5/5, dropped_files_count=3.0 |
| `B1_benign_archive_build` | benign | — | — | — | FP 0/5 (0%) | 16.11 / 16.99 / 18.12 | 17.13 ± 0.75 | 5/5 (100%) | files_processed=27000.0, completed_cleanly=5/5 |
| `B2_benign_python_workload` | benign | — | — | — | FP 0/5 (0%) | 15.31 / 15.33 / 15.42 | 15.35 ± 0.05 | 5/5 (100%) | files_processed=30.0, completed_cleanly=5/5 |

![TTN и Damage Containment](assets/scenarios_ttn_and_damage.png)

## 5. Разбор аномалий

- **Обнаружено аномалий:** 5

  1. **[false_negative]** scenario=`S5_tampering_recon`, run=`0`, horizon=`None`, proba=`None`, thresh=`None`, pids=`[276, 2160, 2356, 2472, 4360, 5128]` — Malware scenario S5_tampering_recon run 0 was not blocked
  2. **[false_negative]** scenario=`S5_tampering_recon`, run=`1`, horizon=`None`, proba=`None`, thresh=`None`, pids=`[448, 536, 1684, 2432, 3780, 4196, 5096, 5476, 5984]` — Malware scenario S5_tampering_recon run 1 was not blocked
  3. **[false_negative]** scenario=`S5_tampering_recon`, run=`2`, horizon=`None`, proba=`None`, thresh=`None`, pids=`[1332, 1452, 2724, 4168, 5436]` — Malware scenario S5_tampering_recon run 2 was not blocked
  4. **[false_negative]** scenario=`S5_tampering_recon`, run=`3`, horizon=`None`, proba=`None`, thresh=`None`, pids=`[1040, 2132, 2212, 5168, 5508, 5872]` — Malware scenario S5_tampering_recon run 3 was not blocked
  5. **[false_negative]** scenario=`S5_tampering_recon`, run=`4`, horizon=`None`, proba=`None`, thresh=`None`, pids=`[2648, 3432, 3672, 3792, 3808, 5056, 5368, 5540, 6140]` — Malware scenario S5_tampering_recon run 4 was not blocked

## 6. Сравнение шага планировщика (`0.5 с` vs `0.2 с`, `mean ± std`)

| Метрика | Шаг `0.5 с` (`run_20261212_233233`) | Шаг `0.2 с` (`run_20261212_235508`) |
|---|---|---|
| `MacroWorkload` Baseline (с, N=5) | `15.074 ± 0.078` | `14.962 ± 0.111` |
| `MacroWorkload` Overhead (с, N=5) | `15.612 ± 0.132` | `15.524 ± 0.066` |
| `Scheduling Jitter` (мс, N=25) | `287.11 ± 124.42` | `103.85 ± 63.41` |
| Задержка сверх рубежа (мс, N=25) | `421.7 ± 119.6` | `242.0 ± 67.2` |
| `S4_ransomware_sim` TTN (с, N=5) | `5.48 ± 0.06` | `5.29 ± 0.06` |
| `S4_ransomware_sim` спасено файлов (%, N=5) | `55.1 ± 0.5%` | `56.8 ± 0.5%` |
