# Syscall AI Detector

Система раннего обнаружения вредоносных процессов в Windows по событиям ядра ETW (Event Tracing for Windows). Детектор состоит из коллектора на C# (.NET) и Python-оркестратора, который оценивает дерево каждого нового процесса каскадом расширяющихся префиксных окон `[0, 5s] → [0, 10s] → [0, 30s]` с помощью моделей XGBoost и завершает подтверждённые угрозы через `taskkill`.

## Архитектура

Пайплайн разделён на офлайн-подготовку моделей и онлайн-мониторинг.

### Офлайн: датасет и обучение

```text
[Сырые ETW-трассы] (data/collected_traces: malware & valid)
        │
        ▼
[src/build_dataset.py + src/features.py]
  - t_start и корни деревьев (дедупликация valid, фильтр завершившихся до горизонта)
  - окна 2s, 5s, 10s, 30s -> out/features.parquet, out/features_network.parquet
        │
        ▼
[src/train.py]
  - StratifiedGroupKFold по trace_file, ограниченный scale_pos_weight
  - Optuna (pr_auc / f1 / roc_auc), калибровка порога T*_edr по бюджету --max-fpr
  - артефакты в out/models/: xgboost_horizon_{5,10,30}s.json,
    metrics_horizon_{5,10,30}s.json, reference_features_horizon_{5,10,30}s.json
```

`SyscallMonitor.exe` (каталог `SyscallMonitor/`, multi-targeting `net8.0;net6.0`) перехватывает `ProcessStart`, `ProcessStop`, `FileIOCreate`, `FileIOWrite`, `RegistryCreate`, `RegistrySetValue` (с нормализацией `\REGISTRY\MACHINE\` к `HKLM\`) и `TcpIp*`, отфильтровывая собственный PID и запись в выходной файл. На Windows 7 используется `NT Kernel Logger`, на Windows 8/10/11 открывается сессия `SyscallMonitorSession`.

`src/features.py` вычисляет вектор признаков по событиям процесса и его потомков внутри окна. Чтобы избежать утечек времени старта и артефактов длины трассы, `src/train.py` исключает `t_first_ProcessStart`, `t_first_ProcessStop`, `t_first_FileIOCreate`, `mean_path_depth`, `frac_events_first_half`, `iat_mean`, `iat_std` и `iat_max`, оставляя **80** эталонных признаков: темп событий (`n_events`, `events_per_sec`, `max_events_1s_bin`, `n_events_le_{1,2,5}s`), граф процессов (`n_pids`, `n_children_spawned`, `max_tree_depth`, `spawn_rate`), LOLBins и утилиты разведки (`n_lolbin_*`, `has_lolbin_*`, `n_lolbin_total`, `n_recon_bins`, `n_unique_recon_bins`), файловую активность (`iosize_*`, доли путей, `n_unique_files_written_userdocs`, доля исполняемых расширений, энтропия имён) и реестр (`n_reg_persistence`, `n_reg_defender_tamper`, доля `HKLM`). Политика пропусков (`NaN` для `t_first_*`, `iat_*`, `mean_*`, `iosize_mean`, `iosize_std`, `write_to_create_ratio`; `0.0` для счётчиков) едина между `train.py`, `FeaturesAdapter` и `diagnose_shap.py`.

### Онлайн: каскад и реагирование

```text
             [Windows Kernel (ETW)]
                        │
                        ▼
              [SyscallMonitor.exe]
                        │ (traces.jsonl)
                        ▼
             [EventIngestionWorker]
                        │
                        ▼
               [ProcessRegistry]
                        │
                        ▼
         [HorizonScheduler (тик 0.5 с)]
           ├── [0, 5s]  -> XGBoost 5s  >= T*_edr_5s
           ├── [0, 10s] -> XGBoost 10s >= T*_edr_10s
           └── [0, 30s] -> XGBoost 30s >= T*_edr_30s
                        │
          ┌─────────────┴─────────────┐
          ▼ (MALICIOUS)               ▼ (BENIGN)
  [ResponseEngine]          [Ожидание след. окна /
(taskkill / SIGKILL)         очистка после 30s]
          │                           │
          └─────────────┬─────────────┘
                        ▼
         [AuditLogger (out/audit.jsonl)]
```

Онлайн-контур запускается через `src/run_orchestrator.py`: `supervisor.py` следит за `SyscallMonitor.exe` и перезапускает его при падении, `ingestion.py` читает `traces.jsonl` в режиме tail с обработкой ротации и битых строк, `registry.py` строит дерево потомков и буферизует out-of-order события (до 50 событий на процесс, TTL 10 с), отбрасывая фоновые процессы без `ProcessStart` и очищая историю после 30 с. `features_adapter.py` выравнивает признаки по `reference_features_horizon_{H}s.json`, `inference.py` сравнивает вероятность с `optimal_threshold_edr`, `response.py` завершает дерево процессов, а `audit.py` пишет вердикты и `timings_ms` в `out/audit.jsonl`.

## Структура репозитория

```text
syscall-ai-detector/
├── .github/workflows/          # CI: ruff, mypy, pytest (Ubuntu + Windows)
├── SyscallMonitor/             # C# ETW-коллектор (Program.cs, .csproj)
├── benchmarks/
│   ├── diagnose_shap.py        # TreeSHAP-диагностика по трассам и PID
│   ├── generate_report.py      # Генерация отчёта и графиков по run-каталогу
│   ├── orchestrator_ctrl.py    # Управление оркестратором в стенде
│   ├── profiler.py             # Сбор CPU/RAM/Disk хоста и процессов
│   ├── run_benchmark.py        # CLI фаз baseline / overhead / scenarios
│   ├── run_scenario.py         # CLI одиночного запуска сценариев
│   ├── workload.py             # Эталонная нагрузка MacroWorkload
│   ├── reporting/              # summary.json, PNG-графики и Markdown-отчёт
│   └── scenarios/              # Безопасные сценарии S1–S7 и B1–B2
├── docs/assets/                # Графики результатов live-бенчмарка
├── scripts/data_collection/    # Сбор чистых трасс на VM и 6 C#-утилит (native_sims/)
├── src/
│   ├── benchmark.py            # Офлайн replay-бенчмарк трасс
│   ├── build_dataset.py        # Сборка out/features.parquet из JSONL
│   ├── features.py             # Извлечение поведенческих признаков
│   ├── model_analysis.ipynb    # Разбор ошибок и важности признаков
│   ├── run_orchestrator.py     # Точка входа онлайн-оркестратора
│   ├── train.py                # Обучение XGBoost, Optuna и калибровка FPR
│   └── orchestrator/           # Модули онлайн-детектора
├── tests/                      # Модульные, интеграционные и benchmark-тесты
├── out/                        # Модели, датасеты и логи (вне Git)
├── pyproject.toml
└── requirements.txt
```

## Установка и сборка

Требования: Python 3.10+, .NET SDK 8.0 (или 6.0 для Windows 7). Для онлайн-сбора ETW и блокировки процессов нужна Windows 7 SP1 / 10 / 11 с правами Администратора; разработка, обучение и `mock-mode` работают на Windows, macOS и Linux.

```bash
git clone https://github.com/PavelSapegin/syscall-ai-detector.git
cd syscall-ai-detector

python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Сборка `SyscallMonitor.exe` для Windows 10/11 (.NET 8.0):

```powershell
cd SyscallMonitor
dotnet build -c Release
cd ..
# Результат: SyscallMonitor\bin\Release\net8.0\SyscallMonitor.exe
```

Автономный бинарник для Windows 7 SP1 (.NET 6.0, self-contained):

```powershell
cd SyscallMonitor
dotnet publish -c Release -f net6.0 -r win-x64 --self-contained -p:PublishSingleFile=true
cd ..
# Результат: SyscallMonitor\bin\Release\net6.0\win-x64\publish\SyscallMonitor.exe
```

## Использование

### Сбор трасс и подготовка датасета

Ручной сбор в `traces.jsonl` (от имени Администратора):

```powershell
SyscallMonitor\bin\Release\net8.0\SyscallMonitor.exe --output=traces.jsonl
```

Для воспроизводимого сбора обучающих трасс на изолированной Windows VM используются скрипты из `scripts/data_collection/` (`build_native_sims.py`, `collect_valid.py`, `collect_malware.py`). Построение табличного датасета из `data/collected_traces/`:

```bash
python3 src/build_dataset.py --traces-root data/collected_traces --output-dir out
```

Скрипт записывает `out/features.parquet`, `out/features_network.parquet` и `out/report.md` для горизонтов `2`, `5`, `10` и `30` секунд.

### Обучение моделей

Оптимизация `pr_auc` (50 итераций Optuna) и калибровка порога $T^*_{edr}$ с ограничением `--max-fpr 0.01`:

```bash
for h in 5 10 30; do
  python3 src/train.py --horizon "$h" --metric pr_auc --n-trials 50 --max-fpr 0.01
done
```

Основные флаги `src/train.py`: `--data-path` (`out/features.parquet`), `--horizon` (`{2,5,10,30}`), `--n-trials`, `--n-splits` (`5`), `--metric` (`{roc_auc,f1,pr_auc}`, по умолчанию `pr_auc`), `--max-fpr` (по умолчанию `0.02`), `--output-dir` (`out/models`).

### Запуск онлайн-оркестратора

Боевой запуск на Windows от имени Администратора:

```powershell
python src\run_orchestrator.py `
  --monitor-cmd "SyscallMonitor\bin\Release\net8.0\SyscallMonitor.exe" `
  --horizons 5 10 30
```

Локальная отладка на macOS/Linux без драйвера ETW:

```bash
# Встроенный эмулятор дроппера
python3 src/run_orchestrator.py --mock-mode --bypass-admin-check --horizons 5 10 30

# Воспроизведение записанной трассы
python3 src/run_orchestrator.py --mock-mode --bypass-admin-check \
  --mock-trace data/collected_traces/valid/valid_py_sqlite_01.jsonl
```

Основные флаги `src/run_orchestrator.py`: `--horizons` (`5.0 10.0 30.0`), `--horizon`, `--threshold` (по умолчанию берётся $T^*_{edr}$ из `metrics_horizon_{H}s.json`), `--traces-path` (`traces.jsonl`), `--monitor-cmd`, `--audit-log` (`out/audit.jsonl`), `--log-file` (`out/orchestrator.log`), `--timer-interval` (`0.5`), `--bypass-admin-check`, `--mock-mode`, `--mock-trace`, `--mock-speedup` (`1.0`), `--process-ttl` (`300.0`).

## Тестирование и проверки

```bash
# Полный прогон тестов
pytest

# Покрытие оркестратора
pytest --cov=src.orchestrator --cov-report=term-missing

# Линтинг, форматирование и проверка типов
ruff check src tests benchmarks scripts/data_collection
ruff format --check src tests benchmarks scripts/data_collection
mypy src tests benchmarks scripts/data_collection
```

При отсутствии обученных весов в репозитории фикстуры в `tests/conftest.py` создают синтетические артефакты для прогона тестов в CI.

## Офлайн-бенчмарки

### Микро-бенчмарки узлов конвейера (pytest-benchmark)

```bash
pytest tests/test_benchmark.py --benchmark-columns=min,mean,stddev,median,max,ops --benchmark-sort=mean
```

| Узел конвейера | Min | Среднее | Медиана ($p50$) | Throughput (OPS) |
|---|---|---|---|---|
| Хантинг дерева процессов | `0.92 мкс` | `1.05 мкс` | `1.04 мкс` | `955,428 ops/s` |
| Инференс модели XGBoost | `60.83 мкс` | `77.36 мкс` | `74.79 мкс` | `12,927 ops/s` |
| Парсинг JSON (батч 200 событий) | `132.71 мкс` | `140.63 мкс` | `139.79 мкс` | `7,111 батчей/с` |
| Реестр (батч 100 событий) | `208.54 мкс` | `220.30 мкс` | `219.37 мкс` | `4,539 батчей/с` |
| Извлечение признаков (50 событий) | `1.45 мс` | `1.52 мс` | `1.51 мс` | `658 процессов/с` |
| Сквозной цикл E2E Tick | `1.87 мс` | `1.94 мс` | `1.93 мс` | `514 процессов/с` |
| Извлечение признаков (500 событий) | `3.11 мс` | `3.19 мс` | `3.20 мс` | `313 процессов/с` |

### Сквозной каскадный replay на трассах

```bash
python3 src/benchmark.py --traces traces.jsonl --max-events-per-trace 100000
```

Отчёт сохраняется в `out/benchmark_report.md`.

### Out-of-Fold метрики моделей по горизонтам

5-fold `StratifiedGroupKFold`, оптимизация `pr_auc` (50 итераций Optuna), калибровка порога $T^*_{edr}$ с `--max-fpr 0.01`, `80` признаков (данные из `out/models/metrics_horizon_{5,10,30}s.json`):

| Горизонт | Выборка (`benign` / `malware`) | Порог $T^*_{edr}$ | `ROC-AUC` | `PR-AUC` | `Precision` | `Recall` | `F1` | Матрица (`TN / FP / FN / TP`) |
|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `5s` | `404` (`337` / `67`) | `0.6459` | `0.9797` | `0.9425` | `0.9811` | `0.7761` | `0.8667` | `336 / 1 / 15 / 52` |
| `10s` | `330` (`263` / `67`) | `0.7621` | `0.9690` | `0.9375` | `0.9556` | `0.6418` | `0.7679` | `261 / 2 / 24 / 43` |
| `30s` | `301` (`234` / `67`) | `0.8208` | `0.9743` | `0.9454` | `0.9583` | `0.6866` | `0.8000` | `232 / 2 / 21 / 46` |

## Системный бенчмарк-стенд (Live Windows 11)

Стенд (`benchmarks/run_benchmark.py`) прогоняет детектор в реальной Windows 11 с `SyscallMonitor.exe` через три фазы (`baseline`, `overhead`, `scenarios`) и пишет артефакты в `out/benchmarks/run_YYYYMMDD_HHMMSS/`:
- `baseline`: замер покоя (`60s`) и эталонной нагрузки `MacroWorkload` без детектора;
- `overhead`: аналогичные замеры при активном `Orchestrator` + `SyscallMonitor.exe`;
- `scenarios`: прогон имитационных сценариев `S1–S7`, `B1–B2` с профилированием `ResourceProfiler` (`0.5s`) и фиксацией `timings_ms` в `audit.jsonl`.

Все сценарии работают в песочнице (`C:\BenchSandbox`), используют инертные заглушки, префикс `SyscallBench_` в реестре и loopback-запросы:

| ID | Категория | Ожид. рубеж | MITRE ATT&CK | Поведение |
|---|---|---:|---|---|
| `S1_dropper_persistence` | malware | `5s` | `T1059.001`, `T1059.003`, `T1105`, `T1547.001` | Файлы-пустышки, запуск штатных утилит, локальная загрузка и тестовый ключ Run |
| `S2_delayed_evasion_10s` | malware | `10s` | `T1497.003`, `T1059.001`, `T1059.003`, `T1547.001` | Пауза 6.5 с перед активной фазой и записью ключа Run |
| `S3_delayed_evasion_30s` | malware | `30s` | `T1497.003`, `T1059.001`, `T1105`, `T1547.001` | Пауза 13 с перед активной фазой, файлами-пустышками и записью ключа Run |
| `S4_ransomware_sim` | malware | `5s` | `T1486`, `T1059.001` | Обратимое XOR-шифрование и переименование 500 decoy-файлов |
| `S5_tampering_recon` | malware | `5s` | `T1562.001`, `T1082`, `T1057`, `T1087.001` | Тестовая запись в HKCU-ветку политики Defender (`tamper_defender_policy_hkcu`), чтение настроек и 5 разведывательных команд (`whoami`, `tasklist`, `systeminfo`, `net user`, `ipconfig`) |
| `S6_orphan_tree` | malware | `5s` | `T1059.003`, `T1059.001`, `T1547.001` | Корень завершается раньше дочернего процесса, продолжающего активность |
| `S7_slow_and_low_boundary` | boundary | — | `T1497.003` | Ожидание 34 с перед активной фазой (за пределами окна `30s`) |
| `B1_benign_archive_build` | benign | — | — | Создание и распаковка архива, копирование текстовых файлов |
| `B2_benign_python_workload` | benign | — | — | Локальная нагрузка JSON/CSV, дочерние процессы и loopback HTTP |

### Команды запуска и анализа

```powershell
# Полный зачётный прогон (5 повторов + 1 прогревочный) с сохранением трасс
python -m benchmarks.run_benchmark `
  --phases baseline overhead scenarios `
  --runs 5 `
  --warmup-runs 1 `
  --keep-traces

# Быстрый smoke-прогон и одиночный сценарий
python -m benchmarks.run_benchmark --smoke
python -m benchmarks.run_scenario --scenario S4_ransomware_sim --sandbox-dir C:\BenchSandbox
```

```bash
# Генерация summary.json, system_benchmark_report.md и графиков из готового прогона
python3 -m benchmarks.generate_report out/benchmarks/run_20261204_213312

# Глобальная сводка важности признаков и TreeSHAP-разбор конкретного PID
python3 benchmarks/diagnose_shap.py --models-dir out/models
python3 benchmarks/diagnose_shap.py \
  --models-dir out/models \
  --traces out/benchmarks/run_20261204_213312/scenarios/traces.jsonl \
  --pid 5492 --horizon 10 --include-descendants
```

### Результаты live-бенчмарка run_20261204_213312

Стенд: `Windows-11-10.0.26200-SP0`, 6 CPU (6 логических / 6 физических), 8173 МБ RAM, Python 3.14.7, 5 зачётных повторов + 1 прогревочный, пороги $T^*_{edr}$: `5s = 0.6459`, `10s = 0.7621`, `30s = 0.8208`.

- Детекция активных атак `S1–S6`: `30/30` (`100.0%`). Сценарии `S1`, `S2`, `S3`, `S4`, `S6` перехвачены на целевых горизонтах, `S5_tampering_recon` блокируется на `10s` (`proba = 0.7732`, `5/5`).
- Ложные срабатывания: `0%` FP на `B1`/`B2` (`0/10`) и `0` фоновых системных FP в `audit.jsonl`.
- Зачистка деревьев процессов: `100%` на всех сценариях; граничный `S7_slow_and_low_boundary` (`sleep = 34 с`) дал `5/5` ожидаемых пропусков за пределами окна `30s`.
- Предотвращение ущерба: `S1_dropper_persistence` остановлен до записи файлов (`0` сброшенных файлов, `TTN p50 = 5.29 с`); в `S4_ransomware_sim` спасено `59.8%` файлов (`299 / 500`, `TTN p50 = 5.33 с`).
- Разбивка задержек (30 детекций, `p50 / p95`): `Scheduling Jitter` `133.68 / 438.68 мс`, `Tree Hunt` `24.29 / 32.35 мс`, `Feature Extraction` `31.39 / 45.70 мс`, `XGBoost Inference` `0.59 / 1.13 мс`, `Response Kill` `69.49 / 87.38 мс`, `Total Eval Internal` `128.07 / 164.55 мс`, задержка сверх рубежа `372.9 мс` (`p50`).
- `MacroWorkload` (`N=5`): `16.053 с → 16.808 с` (`+4.70%` p50 / `+4.34%` mean) при `3995.2 EPS` (`overhead/traces.jsonl` `46.18 МБ/мин`).
- Потребление ресурсов детектора: `SyscallMonitor.exe` использует в среднем `0.10%` CPU в `Idle` и `0.36%` в `Active` (`RAM p50 = 45.1 МБ` / `48.4 МБ`, пик `95.5 МБ`); `Orchestrator (python)` использует `0.20%` CPU в `Idle` и `3.01%` в `Active` (`RAM p50 = 164.8 МБ` / `217.7 МБ`, пик `479.5 МБ`, тренд `+17.10 МБ/мин`).

![Сравнение накладных расходов](docs/assets/overhead_comparison.png)

![Разбивка задержек](docs/assets/latency_breakdown.png)

![TTN и сдерживание ущерба по сценариям](docs/assets/scenarios_ttn_and_damage.png)

![Стабильность памяти в фазе сценариев](docs/assets/ram_stability.png)
