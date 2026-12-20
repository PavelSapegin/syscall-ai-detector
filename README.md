# Syscall AI Detector

Система раннего обнаружения вредоносных процессов в Windows по событиям ядра ETW (Event Tracing for Windows). Состоит из C#-коллектора `SyscallMonitor.exe` и Python-оркестратора, который читает поток событий из `stdout`-пайпа, оценивает дерево каждого нового процесса каскадом окон `[0, 5s] → [0, 10s] → [0, 30s]` моделями XGBoost и завершает подтверждённые угрозы.

## Быстрый старт

Веса моделей в `out/models/` не хранятся в Git: перед запуском скачайте архив `models.zip` из GitHub Releases ([`v1.0.0`](https://github.com/PavelSapegin/syscall-ai-detector/releases/tag/v1.0.0)) и распакуйте его в корень репозитория (датасет трасс доступен на Hugging Face: [`Bober227/syscall-ai-detector`](https://huggingface.co/datasets/Bober227/syscall-ai-detector)).

Локальный запуск в `--mock-mode` (работает на Windows, macOS и Linux без драйвера ETW):

```bash
# 1. Установить зависимости
pip install -r requirements.txt

# 2. Запустить оркестратор на встроенном эмуляторе дроппера (остановить через Ctrl+C спустя ~10 с)
python3 src/run_orchestrator.py --mock-mode --bypass-admin-check --horizons 5 10 30

# 3. Проверить журнал решений
cat out/audit.jsonl
```

Подробнее о флагах и боевом запуске в Windows — в разделах [Использование](#использование) и [Конфигурация](#конфигурация).

## Установка и сборка

Требования: **Python 3.10+** (для Windows 7 SP1 — **Python 3.8.10**), **.NET SDK 8.0** (или **6.0** для Windows 7). Онлайн-сбор ETW и завершение процессов работают на Windows 7 SP1 / 10 / 11 с правами Администратора; обучение моделей, тесты и `--mock-mode` работают на Windows, macOS и Linux.

### Python-окружение

```bash
git clone https://github.com/PavelSapegin/syscall-ai-detector.git
cd syscall-ai-detector

python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### Сборка `SyscallMonitor.exe`

Для Windows 10/11 (.NET 8.0):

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

### Онлайн-детектор (Windows, от имени Администратора)

```powershell
python src\run_orchestrator.py `
  --monitor-cmd "SyscallMonitor\bin\Release\net8.0\SyscallMonitor.exe" `
  --horizons 5 10 30
```

Оркестратор запускает `SyscallMonitor.exe` с `--stdout` и `--exclude-pid`, читает JSONL-события из пайпа, отслеживает деревья процессов с шагом `0.2 с` и пишет вердикты в `out/audit.jsonl`.

### Локальная отладка и воспроизведение трасс

```bash
# Встроенный эмулятор дроппера
python3 src/run_orchestrator.py --mock-mode --bypass-admin-check --horizons 5 10 30

# Воспроизведение записанной трассы
python3 src/run_orchestrator.py --mock-mode --bypass-admin-check \
  --mock-trace data/collected_traces/valid/valid_py_sqlite_01.jsonl
```

### Сбор трасс и обучение моделей

Ручной сбор сырых событий в `traces.jsonl` (Windows, от имени Администратора):

```powershell
SyscallMonitor\bin\Release\net8.0\SyscallMonitor.exe --output=traces.jsonl
```

Для автоматизированного сбора обучающих трасс на изолированной Windows VM используются скрипты в `scripts/data_collection/` (`build_native_sims.py`, `collect_valid.py`, `collect_malware.py`).

Построение табличного датасета (`out/features.parquet`, `out/features_network.parquet`, `out/report.md`) для горизонтов `2`, `5`, `10` и `30` секунд:

```bash
python3 src/build_dataset.py --traces-root data/collected_traces --output-dir out
```

Обучение моделей XGBoost (50 итераций Optuna по `pr_auc`, калибровка порога $T^*_{edr}$ с `--max-fpr 0.01`):

```bash
for h in 5 10 30; do
  python3 src/train.py --horizon "$h" --metric pr_auc --n-trials 50 --max-fpr 0.01
done
```

## Конфигурация

### Флаги `src/run_orchestrator.py`

| Флаг | По умолчанию | Описание |
|---|---|---|
| `--horizons` | `5.0 10.0 30.0` | Горизонты каскада в секундах |
| `--horizon` | — | Одиночный горизонт (переопределяет `--horizons`) |
| `--threshold` | из `metrics_horizon_{H}s.json` | Порог срабатывания (по умолчанию $T^*_{edr}$) |
| `--monitor-cmd` | автопоиск | Путь к `SyscallMonitor.exe` |
| `--timer-interval` | `0.2` | Шаг проверки планировщика `HorizonScheduler` в секундах |
| `--process-ttl` | `300.0` | TTL хранения записей о процессах в секундах |
| `--dump-traces` | — | Опциональный дамп потока из пайпа в JSONL-файл |
| `--stats-out` | — | Сохранение статистики потока событий (EPS, МБ) |
| `--audit-log` | `out/audit.jsonl` | Путь к журналу вердиктов и `timings_ms` |
| `--log-file` | `out/orchestrator.log` | Путь к текстовому логу оркестратора |
| `--traces-path` | `traces.jsonl` | Путь к трассе (используется в `--mock-mode`) |
| `--mock-mode` | `false` | Запуск без ETW-драйвера |
| `--mock-trace` | — | JSONL-файл для воспроизведения в `--mock-mode` |
| `--mock-speedup` | `1.0` | Ускорение времени при воспроизведении трассы |
| `--bypass-admin-check` | `false` | Пропустить проверку прав Администратора |

### Флаги `src/train.py`

| Флаг | По умолчанию | Описание |
|---|---|---|
| `--data-path` | `out/features.parquet` | Путь к таблице признаков |
| `--horizon` | `5` | Горизонт обучения (`2`, `5`, `10`, `30`) |
| `--metric` | `pr_auc` | Целевая метрика Optuna (`roc_auc`, `f1`, `pr_auc`) |
| `--n-trials` | `50` | Число итераций подбора гиперпараметров |
| `--n-splits` | `5` | Число фолдов `StratifiedGroupKFold` |
| `--max-fpr` | `0.02` | Бюджет FPR для калибровки $T^*_{edr}$ |
| `--output-dir` | `out/models` | Каталог сохранения весов, метрик и эталонных фич |

## Архитектура

Пайплайн разделён на офлайн-подготовку моделей и онлайн-мониторинг.

### Офлайн-контур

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

- `SyscallMonitor.exe` (multi-targeting `net8.0;net6.0`) перехватывает `ProcessStart`, `ProcessStop`, `FileIOCreate`, `FileIOWrite`, `RegistryCreate`, `RegistrySetValue` (с нормализацией `\REGISTRY\MACHINE\` к `HKLM\`) и `TcpIp*`, отфильтровывая собственный PID, `--exclude-pid` и запись в выходной файл. На Windows 7 используется `NT Kernel Logger`, на Windows 8/10/11 — сессия `SyscallMonitorSession`.
- `src/features.py` извлекает **80** поведенческих признаков: темп событий (`n_events`, `events_per_sec`, `max_events_1s_bin`, `n_events_le_{1,2,5}s`), граф процессов (`n_pids`, `n_children_spawned`, `max_tree_depth`, `spawn_rate`), LOLBins и утилиты разведки (`n_lolbin_*`, `has_lolbin_*`, `n_lolbin_total`, `n_recon_bins`, `n_unique_recon_bins`), файловые операции (`iosize_*`, доли путей, `n_unique_files_written_userdocs`, доля исполняемых расширений, энтропия имён) и реестр (`n_reg_persistence`, `n_reg_defender_tamper`, доля `HKLM`). Единая обработка пропусков (`NaN` для статистик интервалов и размеров I/O, `0.0` для счётчиков) используется в обучении и онлайн-инференсе.

### Онлайн-контур

```text
             [Windows Kernel (ETW)]
                        │
                        ▼
              [SyscallMonitor.exe]
                        │ (stdout-пайп)
                        ▼
             [EventIngestionWorker]
                        │
                        ▼
               [ProcessRegistry]
                        │
                        ▼
        [HorizonScheduler (тик 0.2 с)]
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

`supervisor.py` запускает и перезапускает `SyscallMonitor.exe`, `ingestion.py` читает поток из `stdout`-пайпа (или `traces.jsonl` в `--mock-mode`), `registry.py` строит дерево потомков и очищает историю после 30 с, `features_adapter.py` выравнивает вектор по `reference_features_horizon_{H}s.json`, `inference.py` сравнивает вероятность с `optimal_threshold_edr`, `response.py` завершает дерево процессов, а `audit.py` записывает результат и `timings_ms` в `out/audit.jsonl`.

### Структура репозитория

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
│   ├── run_orchestrator.py     # Точка входа онлайн-оркестратора
│   ├── train.py                # Обучение XGBoost, Optuna и калибровка FPR
│   └── orchestrator/           # Модули онлайн-детектора
├── tests/                      # Модульные, интеграционные и benchmark-тесты
├── out/                        # Модели, датасеты и логи (вне Git)
├── pyproject.toml
└── requirements.txt
```

## Тестирование и качество кода

```bash
# Полный прогон тестов (при отсутствии весов в out/models создаются синтетические фикстуры)
pytest

# Покрытие оркестратора
pytest --cov=src.orchestrator --cov-report=term-missing

# Линтинг, форматирование и проверка типов
ruff check src tests benchmarks scripts/data_collection
ruff format --check src tests benchmarks scripts/data_collection
mypy src tests benchmarks scripts/data_collection
```

## Офлайн-бенчмарки

### Микро-бенчмарки узлов конвейера (`pytest-benchmark`)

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

## Системные бенчмарки

`benchmarks/run_benchmark.py` проверяет работу детектора в боевом режиме вместе с `SyscallMonitor.exe` через три фазы: `baseline` (простой 60 с и эталонная нагрузка `MacroWorkload` без детектора), `overhead` (те же замеры при включённом детекторе) и `scenarios` (имитации атак `S1–S7` и легитимные нагрузки `B1–B2` с замером времени реакции и ресурсов).

Сценарии безопасны: они выполняются в изолированной папке (`C:\BenchSandbox`), используют файлы-пустышки, тестовые ключи реестра с префиксом `SyscallBench_` и локальный HTTP-трафик.

| ID | Категория | Ожид. рубеж | MITRE ATT&CK | Описание |
|---|---|---:|---|---|
| `S1_dropper_persistence` | malware | `5s` | `T1059.001`, `T1059.003`, `T1105`, `T1547.001` | Типичный дроппер: запускает `cmd`/`PowerShell`, скачивает заглушку по localhost, прописывает тестовый ключ автозагрузки `Run` и пытается сбросить файлы на диск |
| `S2_delayed_evasion_10s` | malware | `10s` | `T1497.003`, `T1059.001`, `T1059.003`, `T1547.001` | Обход первого окна: ждёт 6.5 с без активности, затем запускает оболочки, сбрасывает 8 файлов-пустышек и создаёт ключ `Run` |
| `S3_delayed_evasion_30s` | malware | `30s` | `T1497.003`, `T1059.001`, `T1105`, `T1547.001` | Обход окон `5s` и `10s`: ждёт 13 с, после чего запускает `PowerShell`, сбрасывает 24 файла и создаёт ключ `Run` |
| `S4_ransomware_sim` | malware | `5s` | `T1486`, `T1059.001` | Шифровальщик: через `PowerShell` поочерёдно XOR-шифрует и переименовывает 500 тестовых файлов (проверяет, сколько файлов детектор успеет спасти) |
| `S5_tampering_recon` | malware | `5s` | `T1562.001`, `T1082`, `T1057`, `T1087.001` | Безфайловая разведка: создаёт тестовый ключ в HKCU-ветке политики Defender и напрямую запускает 5 утилит (`whoami`, `tasklist`, `systeminfo`, `net user`, `ipconfig`) без `cmd`/`PowerShell` |
| `S6_orphan_tree` | malware | `5s` | `T1059.003`, `T1059.001`, `T1547.001` | Осиротевшее дерево: родительский процесс порождает дочерний (с дропом и ключом `Run`) и сразу завершается; проверяет, что детектор не теряет потомков |
| `S7_slow_and_low_boundary` | boundary | — | `T1497.003` | Граничный тест: спит 34 с (дольше максимального окна `30s`), после чего начинает активность; ожидаемо проходит мимо детектора |
| `B1_benign_archive_build` | benign | — | — | Проверка на ложные тревоги под тяжёлым I/O: упаковка, распаковка и копирование 27 000 обычных текстовых файлов |
| `B2_benign_python_workload` | benign | — | — | Проверка на ложные тревоги на рабочих скриптах: обработка JSON/CSV, запуск дочерних Python-процессов и локальные HTTP-запросы |

### Команды запуска и анализа

```powershell
# Полный зачётный прогон (5 повторов + 1 прогревочный)
python -m benchmarks.run_benchmark `
  --phases baseline overhead scenarios `
  --runs 5 `
  --warmup-runs 1

# Быстрый smoke-прогон и одиночный сценарий
python -m benchmarks.run_benchmark --smoke
python -m benchmarks.run_scenario --scenario S4_ransomware_sim --sandbox-dir C:\BenchSandbox
```

```bash
# Генерация summary.json, system_benchmark_report.md и графиков из готового прогона
python3 -m benchmarks.generate_report out/benchmarks/run_20261212_235508

# Глобальная сводка важности признаков и TreeSHAP-разбор конкретного PID
# (для разбора трасс бенчмарк нужно предварительно запустить с флагом --keep-traces)
python3 benchmarks/diagnose_shap.py --models-dir out/models
python3 benchmarks/diagnose_shap.py \
  --models-dir out/models \
  --traces out/benchmarks/run_20261212_235508/scenarios/traces.jsonl \
  --pid 5492 --horizon 10 --include-descendants
```

### Результаты замеров (Windows 11)

Полные таблицы замеров c паспортом стенда вынесены в [docs/benchmarks.md](docs/benchmarks.md), [обзор аналогов и научной литературы](docs/related_work.md) — в `docs/related_work.md`.

Замеры выполнены на Windows 11 (VM: 6 vCPU, 8 ГБ RAM, Python 3.14.7) — по 5 зачётных повторов на сценарий плюс 1 прогревочный, с калиброванными порогами `5s = 0.6459`, `10s = 0.7621`, `30s = 0.8208` и шагом планировщика `0.2 с`.

- **Перехват угроз:** 5 из 6 атакующих сценариев (`S1`, `S2`, `S3`, `S4`, `S6`) блокируются в 100% запусков (`25/25`) строго на своих рубежах и с полной зачисткой всех дочерних процессов.
- **Ограничения и границы:** безфайловая разведка `S5` дала `0/5` — без `cmd`/`PowerShell` вероятность на `10s` держится в районе `0.751` (чуть ниже порога `0.7621`), так как сенсор не собирает чтение реестра и аргументы командной строки. Граничный `S7` (задержка 34 с) ожидаемо прошёл все 5 раз за пределами 30-секундного каскада.
- **Ложные срабатывания:** `0%` на обеих легитимных нагрузках (`B1`, `B2` — `0/10`) и `0` тревог во время эталонной нагрузки `MacroWorkload`.
- **Сдерживание ущерба:** дроппер `S1` останавливается на `5.2 с` до записи файлов на диск (`0` сброшенных файлов); шифровальщик `S4` блокируется на `5.3 с`, спасая в среднем `56.8%` файлов (`284` из `500`).
- **Скорость реакции:** полная задержка сверх сработавшего рубежа составляет `~0.23 с` по медиане (`0.33 с` на p95). Из них около `90 мс` уходит на ожидание тика планировщика, `~45 мс` — на сбор дерева и извлечение признаков, меньше `1 мс` — на инференс XGBoost и `~52 мс` — на `taskkill`.
- **Влияние на систему:** замедление нагрузочного теста `MacroWorkload` составляет `3.8%` при потоке `~3500` событий/с без записи трасс на диск. В простое детектор добавляет около `1.3%` загрузки CPU и `~250 МБ` оперативной памяти (`SyscallMonitor.exe` держится в районе `43–50 МБ`, Python-оркестратор — `165–240 МБ` без утечек).

### Влияние шага планировщика (0.5 с vs 0.2 с)

| Метрика | Шаг 0.5 с | Шаг 0.2 с (по умолчанию) |
|---|---|---|
| Замедление `MacroWorkload` (медиана / среднее) | `+3.43% / +3.57%` | `+3.82% / +3.75%` |
| Ожидание тика планировщика (p50 / p95) | `312.5 / 430.0 мс` | `89.2 / 196.5 мс` |
| Полная задержка сверх рубежа (p50 / p95) | `457.7 / 556.1 мс` | `225.8 / 332.8 мс` |
| Время блокировки `S4` (медиана) | `5.47 с` | `5.31 с` |
| Спасено файлов в `S4` | `55.0% (275/500)` | `56.8% (284/500)` |

Переход на `0.2 с` ускоряет реакцию сверх рубежа вдвое и спасает больше файлов при росте системного оверхеда меньше чем на `0.4 п.п.`.

![Сравнение накладных расходов](docs/assets/overhead_comparison.png)

![Разбивка задержек](docs/assets/latency_breakdown.png)

![TTN и сдерживание ущерба по сценариям](docs/assets/scenarios_ttn_and_damage.png)

![Стабильность памяти в фазе сценариев](docs/assets/ram_stability.png)

## Лицензия

[MIT](LICENSE)
