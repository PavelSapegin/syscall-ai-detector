# Syscall AI Detector

Система раннего поведенческого обнаружения вредоносных процессов по событиям ядра Windows (ETW) с использованием моделей градиентного бустинга (XGBoost).

---

## Содержание

- [1. О проекте](#1-о-проекте)
  - [Концепция и решаемая задача](#концепция-и-решаемая-задача)
  - [Ключевые особенности](#ключевые-особенности)
- [2. Архитектура системы](#2-архитектура-системы)
  - [Фаза 1. Офлайн: Подготовка данных и обучение моделей](#фаза-1-офлайн-подготовка-данных-и-обучение-моделей)
  - [Фаза 2. Онлайн: Непрерывный мониторинг и каскадное реагирование](#фаза-2-онлайн-непрерывный-мониторинг-и-каскадное-реагирование)
- [3. Компоненты системы](#3-компоненты-системы)
  - [SyscallMonitor (C# / .NET)](#syscallmonitor-c--net)
  - [Генерация признаков (features.py и build_dataset.py)](#генерация-признаков-featurespy-и-build_datasetpy)
  - [Пайплайн обучения (train.py)](#пайплайн-обучения-trainpy)
  - [Онлайн-оркестратор (src/orchestrator/)](#онлайн-оркестратор-srcorchestrator)
- [4. Структура репозитория](#4-структура-репозитория)
- [5. Установка и настройка](#5-установка-и-настройка)
- [6. Сценарии использования](#6-сценарии-использования)
  - [Сценарий 1: Сбор сырых трасс](#сценарий-1-сбор-сырых-трасс)
  - [Сценарий 2: Построение датасета](#сценарий-2-построение-датасета)
  - [Сценарий 3: Обучение моделей](#сценарий-3-обучение-моделей)
  - [Сценарий 4: Боевой запуск онлайн-детектора](#сценарий-4-боевой-запуск-онлайн-детектора)
  - [Сценарий 5: Локальное тестирование в Mock-режиме](#сценарий-5-локальное-тестирование-в-mock-режиме)
- [7. Тестирование и качество кода](#7-тестирование-и-качество-кода)
- [8. Офлайн-бенчмарки и микро-профилирование](#8-офлайн-бенчмарки-и-микро-профилирование)
  - [Микро-бенчмарки узлов конвейера (pytest-benchmark)](#микро-бенчмарки-узлов-конвейера-pytest-benchmark)
  - [Сквозной каскадный бенчмарк на трассах (benchmark.py)](#сквозной-каскадный-бенчмарк-на-трассах-benchmarkpy)
  - [Out-of-Fold метрики моделей по горизонтам](#out-of-fold-метрики-моделей-по-горизонтам)
- [9. Системный бенчмарк-стенд (Live Windows 11)](#9-системный-бенчмарк-стенд-live-windows-11)
  - [Сценарии проверки (`S1–S7`, `B1–B2`)](#сценарии-проверки-s1s7-b1b2)
  - [Фазы стенда и отчётность](#фазы-стенда-и-отчётность)
  - [Команды запуска, перегенерации отчёта и SHAP-диагностики](#команды-запуска-перегенерации-отчёта-и-shap-диагностики)
  - [Результаты live-бенчмарка (`run_20261204_213312`)](#результаты-live-бенчмарка-run_20261204_213312)

---

## 1. О проекте

### Концепция и решаемая задача

Сигнатурные антивирусы проверяют файлы до запуска, но не видят атак, использующих упаковщики, шифрование или штатные системные утилиты (LOLBins: `powershell.exe`, `cmd.exe`, `certutil.exe`, `mshta.exe` и др.).

**Syscall AI Detector** анализирует поведение процесса в реальном времени в первые секунды его жизни:
1. Перехватывает события ядра Windows через **ETW (Event Tracing for Windows)** без перехвата системных таблиц (SSDT/IRP).
2. Оценивает дерево процессов **каскадом расширяющихся префиксных окон**: `[0, 5s] → [0, 10s] → [0, 30s]`.
3. Классифицирует поведение каждого окна отдельной моделью **XGBoost** с калиброванным порогом контроля ложных срабатываний (`--max-fpr`).
4. При обнаружении угрозы немедленно завершает корневой процесс и всех его потомков.

### Ключевые особенности

- **Каскад расширяющихся префиксных окон (`[0, 5s] → [0, 10s] → [0, 30s]`)**: если на 5 секундах процесс ещё не проявил вредоносной активности (например, использует задержку старта) или не превысил порог, он остаётся под наблюдением и перепроверяется на рубежах `10s` и `30s`.
- **Хантинг деревьев процессов (`ProcessRegistry`)**: признаки считаются не по одиночному PID, а по всему дереву потомков корня (включая осиротевших потомков, если родитель завершился раньше).
- **Защита от Data Leakage и Train/Serve Skew**: из матрицы признаков исключаются идентификаторы, абсолютные метки времени, PID, пути трасс и артефактные метрики (`t_first_ProcessStart`, `t_first_ProcessStop`, `t_first_FileIOCreate`, `mean_path_depth`, `frac_events_first_half`, `iat_mean`, `iat_std`, `iat_max`); политика заполнения пропусков (`NaN` vs `0.0`) строго едина между `train.py`, `FeaturesAdapter` и `diagnose_shap.py`.
- **Калибровка порогов $T^*$ с контролем FPR (`--max-fpr`)**: вместо поиска порога только по максимуму $F_1$ боевой порог $T^*_{edr}$ выбирается на OOF-предсказаниях так, чтобы удерживать `FPR <= max_fpr` (по умолчанию `0.02`, для боевого каскада — `0.01`).
- **Отказоустойчивость**: супервизор перезапускает `SyscallMonitor.exe` при сбое, потоковый tail-reader устойчив к обрывам JSON-строк и ротации файла трасс.
- **Mock-режим**: отладка полного пайплайна на macOS/Linux без прав администратора и драйвера ETW.

---

## 2. Архитектура системы

Проект разделён на офлайн-контур обучения и онлайн-контур мониторинга и реагирования.

### Фаза 1. Офлайн: Подготовка данных и обучение моделей

```text
[Сырые ETW-трассы] (data/collected_traces: malware & valid)
        │
        ▼
[build_dataset.py / features.py]
  - Вычисление t_start и корней деревьев (deduplication + alive filter)
  - Расчет окон горизонтов: 2s, 5s, 10s, 30s
  - Извлечение поведенческих признаков без утечек
        │
        ▼
[out/features.parquet] (Табличный датасет)
        │
        ▼
[train.py]
  - StratifiedGroupKFold по сессиям трассировки (trace_file)
  - Компенсация дисбаланса классов (ограниченный scale_pos_weight)
  - Оптимизация гиперпараметров в Optuna (pr_auc / f1 / roc_auc)
  - Калибровка порога T*_edr по бюджету FPR (--max-fpr)
        │
        ▼
[Готовые артефакты в out/models/]
  ├── xgboost_horizon_{5,10,30}s.json            (Модели XGBoost)
  ├── metrics_horizon_{5,10,30}s.json            (Пороги T*_edr, T*_f1 и метрики)
  └── reference_features_horizon_{5,10,30}s.json (Схема 80 признаков)
```

### Фаза 2. Онлайн: Непрерывный мониторинг и каскадное реагирование

```text
┌────────────────────────────────────────────────────────────────────────┐
│                          Windows Kernel (ETW)                          │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │ Низкоуровневые события ядра
                                    ▼
       ┌─────────────────────────────────────────────────────────┐
       │             SyscallMonitor.exe (C# / .NET)              │
       │     (Контролируется Watchdog-супервизором Orchestrator) │
       └────────────────────────────┬────────────────────────────┘
                                    │ Поток traces.jsonl
                                    ▼
       ┌─────────────────────────────────────────────────────────┐
       │             EventIngestionWorker (Потоковый tail)       │
       └────────────────────────────┬────────────────────────────┘
                                    │ Спарсенные события
                                    ▼
       ┌─────────────────────────────────────────────────────────┐
       │        ProcessRegistry (Граф процессов и буфер событий) │
       └────────────────────────────┬────────────────────────────┘
                                    │
                  [HorizonScheduler] (Таймер каждые 0.5с)
                                    │
       ┌────────────────────────────┼────────────────────────────┐
       ▼ ([0, 5s])                  ▼ ([0, 10s])                 ▼ ([0, 30s])
  [Рубеж 1: 5.0с]              [Рубеж 2: 10.0с]             [Рубеж 3: 30.0с]
  (Модель XGBoost 5s)          (Модель XGBoost 10s)         (Модель XGBoost 30s)
       │                            │                            │
       └────────────────────────────┼────────────────────────────┘
                                    │
                                    ▼
                       [Process Tree Hunter]
                    (Сбор PID корня + всех потомков)
                                    │
                                    ▼
                       [FeaturesAdapter]
                  (Расчет 80 эталонных признаков окна)
                                    │
                                    ▼
                       [InferenceEngine]
                     (P(Malware) >= T*_edr_H)
                                    │
                       ┌────────────┴────────────┐
                       ▼                         ▼
              [P >= T*_edr_H]            [P < T*_edr_H]
                       │                         │
              [ResponseEngine]              [Legitimate]
         (taskkill / psutil tree)     (Переход к след. окну)
                       │                         │
                       └────────────┬────────────┘
                                    ▼
                       [AuditLogger (out/audit.jsonl)]
```

---

## 3. Компоненты системы

### SyscallMonitor (C# / .NET)

Расположен в [`SyscallMonitor/`](SyscallMonitor/). Сборщик событий ядра Windows на базе `Microsoft.Diagnostics.Tracing.TraceEvent`:
- **Multi-targeting (`net8.0;net6.0`)**: на Windows 7 (NT 6.1) использует `NT Kernel Logger`, на Windows 8+ / 10 / 11 — изолированную сессию `SyscallMonitorSession`.
- **CLI-параметры**: `--kernel-logger`, `--session-name=<name>`, `--process-name=<name>`, `--output=<file>` (по умолчанию `traces.jsonl`).
- **Очистка и шумоподавление**: перед стартом закрывает зависшие одноимённые ETW-сессии, фильтрует собственный PID и запись в выходной `traces.jsonl`.
- **События ядра**: `ProcessStart`, `ProcessStop`, `FileIOCreate`, `FileIOWrite`, `RegistryCreate`, `RegistrySetValue` (с нормализацией `\REGISTRY\MACHINE\` $\to$ `HKLM\`), `TcpIp*`.

### Генерация признаков (`features.py` и `build_dataset.py`)

- [`src/features.py`](src/features.py): чистая функция `extract_features(events, t_start, horizon)`, не зависящая от файловой системы. После фильтрации утечных и артефактных полей в [`src/train.py`](src/train.py) модель обучается на **80 эталонных признаках**:
  - объём и темп событий (`n_events`, `events_per_sec`, `max_events_1s_bin`, `n_events_le_{1,2,5}s`);
  - структура дерева процессов (`n_pids`, `n_children_spawned`, `max_tree_depth`, `spawn_rate`);
  - счётчики и флаги LOLBins (`n_lolbin_*`, `has_lolbin_*`, `n_lolbin_total`) и системных утилит разведки (`n_recon_bins`, `n_unique_recon_bins`);
  - файловые операции: создания/записи, уникальные файлы/каталоги (`n_unique_files_written_userdocs`), размеры записей (`iosize_*`), доли путей (`system`, `temp`, `userdocs`, `startup`, `appdata`), доля исполняемых расширений, энтропия имён файлов;
  - реестр: создания, записи значений, уникальные ключи, ключи автозагрузки (`n_reg_persistence`), вмешательство в политики/службы Defender (`n_reg_defender_tamper`), доля `HKLM`;
  - энтропия типов событий, отношение записей к созданиям и `t_first_*` (кроме исключённых).
- [`src/build_dataset.py`](src/build_dataset.py): потоковое построчное чтение JSONL-трасс, выделение корней, фильтрация процессов, завершившихся до границы горизонта, и сохранение таблиц `out/features.parquet` и `out/features_network.parquet` для горизонтов `2`, `5`, `10`, `30` секунд.

### Пайплайн обучения (`train.py`)

[`src/train.py`](src/train.py):
- **Групповая кросс-валидация**: `StratifiedGroupKFold(groups=trace_file)` — все процессы одной трассы попадают строго в один фолд.
- **Компенсация дисбаланса**: `scale_pos_weight` ограничен сверху для предотвращения завышения априорной вероятности.
- **Оптимизация в Optuna**: подбор гиперпараметров XGBoost по метрике `pr_auc` (по умолчанию), `f1` или `roc_auc`.
- **Калибровка порога $T^*_{edr}$**: выбор минимального порога по OOF-предсказаниям, удовлетворяющего `FPR <= --max-fpr` (дополнительно сохраняется `optimal_threshold_f1`).
- **Синхронизация схемы**: сохранение `reference_features_horizon_{H}s.json`, `metrics_horizon_{H}s.json` и весов `xgboost_horizon_{H}s.json` в `out/models/`.

### Онлайн-оркестратор (`src/orchestrator/`)

Точка входа — [`src/run_orchestrator.py`](src/run_orchestrator.py):
- `supervisor.py` — запуск и автоперезапуск `SyscallMonitor.exe` (Watchdog).
- `ingestion.py` — асинхронный tail-reader `traces.jsonl` с обработкой битых строк и ротации.
- `registry.py` — потокобезопасный граф процессов, буферизация out-of-order событий, очистка буферов после `30s` и TTL-сборка мусора.
- `features_adapter.py` — вычисление признаков окна и выравнивание по `reference_features_horizon_{H}s.json` с единой политикой `NaN`/`0.0`.
- `inference.py` — загрузка моделей и калиброванных порогов $T^*_{edr}$ для `[5, 10, 30]`.
- `scheduler.py` — каскадный планировщик с шагом `0.5` с.
- `response.py` — завершение дерева процессов (`taskkill /F /T /PID` на Windows, `psutil` + `SIGKILL` на Unix).
- `audit.py` — запись структурированных вердиктов и таймингов `timings_ms` в `out/audit.jsonl`.
- `mock_monitor.py` — эмуляция/воспроизведение трасс без драйвера ETW.

---

## 4. Структура репозитория

```text
syscall-ai-detector/
├── .github/
│   └── workflows/
│       ├── python-quality.yml          # Ruff check/format и Mypy
│       └── tests.yml                   # Запуск Pytest на Windows и Linux
├── SyscallMonitor/                     # C# ETW-коллектор (.NET 8.0 / 6.0)
│   ├── Program.cs
│   └── SyscallMonitor.csproj
├── benchmarks/                         # Бенчмарки, сценарии, отчётность и SHAP
│   ├── diagnose_shap.py                # CLI TreeSHAP-диагностики по трассам и PID
│   ├── generate_report.py              # CLI перегенерации отчёта и графиков
│   ├── orchestrator_ctrl.py            # Управление оркестратором в стенде
│   ├── profiler.py                     # Профайлер CPU/RAM/Disk хоста и процессов
│   ├── run_benchmark.py                # CLI фаз baseline / overhead / scenarios
│   ├── run_scenario.py                 # CLI одиночного запуска сценариев
│   ├── workload.py                     # Детерминированная нагрузка MacroWorkload
│   ├── reporting/                      # Генерация summary.json, PNG и Markdown
│   │   ├── charts.py
│   │   ├── markdown_builder.py
│   │   └── metrics.py
│   └── scenarios/                      # Безопасные сценарии S1–S7 и B1–B2
│       ├── base.py
│       ├── models.py
│       ├── registry.py
│       ├── sandbox.py
│       ├── scenarios.py
│       └── worker.py
├── docs/
│   └── assets/                         # Финальные графики для документации
│       ├── latency_breakdown.png
│       ├── overhead_comparison.png
│       ├── ram_stability.png
│       └── scenarios_ttn_and_damage.png
├── scripts/
│   ├── data_collection/                # Автономный сбор чистых ETW-трасс на VM
│   │   ├── art_extractor.py
│   │   ├── build_native_sims.py
│   │   ├── collect_malware.py
│   │   ├── collect_valid.py
│   │   ├── common.py
│   │   ├── prune_broken_malware.py
│   │   └── native_sims/                # 6 нативных C#-утилит (.NET 8.0)
│   ├── dump_orchestrator_md.py
│   └── run_atomic_tests.ps1
├── src/
│   ├── benchmark.py                    # Офлайн replay-бенчмарк трасс
│   ├── build_dataset.py                # Сборка табличного датасета из JSONL
│   ├── features.py                     # Извлечение поведенческих признаков
│   ├── model_analysis.ipynb            # Ноутбук анализа ошибок и признаков
│   ├── run_orchestrator.py             # CLI онлайн-оркестратора
│   ├── train.py                        # Обучение XGBoost, Optuna и калибровка FPR
│   └── orchestrator/                   # Модули онлайн-детектора
├── tests/                              # Модульные, интеграционные и benchmark-тесты
├── out/                                # Артефакты (не версионируется в Git)
│   ├── features.parquet
│   ├── models/
│   └── benchmarks/run_YYYYMMDD_HHMMSS/
├── pyproject.toml                      # Конфигурация ruff, mypy, pytest
└── requirements.txt
```

---

## 5. Установка и настройка

### Системные требования

- **Эксплуатация (online):** Windows 7 (SP1) / Windows 10 / Windows 11 / Windows Server с правами Администратора.
- **Разработка, обучение и отладка:** Windows, macOS или Linux; Python 3.10+.
- **Сборка `SyscallMonitor` и C#-утилит:** .NET SDK 8.0 (или .NET SDK 6.0 для Windows 7).

### Шаг 1. Клонирование и виртуальное окружение

```bash
git clone https://github.com/PavelSapegin/syscall-ai-detector.git
cd syscall-ai-detector

python3 -m venv .venv
source .venv/bin/activate   # На Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### Шаг 2. Сборка SyscallMonitor

Для **Windows 10 / 11 (.NET 8.0)**:
```powershell
cd SyscallMonitor
dotnet build -c Release
cd ..
```
Исполняемый файл: `SyscallMonitor\bin\Release\net8.0\SyscallMonitor.exe`.

Для **Windows 7 SP1 (.NET 6.0, self-contained)**:
```powershell
cd SyscallMonitor
dotnet publish -c Release -f net6.0 -r win-x64 --self-contained -p:PublishSingleFile=true
cd ..
```
Бинарник: `SyscallMonitor\bin\Release\net6.0\win-x64\publish\SyscallMonitor.exe`.

---

## 6. Сценарии использования

### Сценарий 1: Сбор сырых трасс

Ручной сбор в `traces.jsonl` (требуются права Администратора):
```powershell
SyscallMonitor\bin\Release\net8.0\SyscallMonitor.exe
```

Для воспроизводимого сбора чистого обучающего датасета на изолированной Windows VM предусмотрен комплект в `scripts/data_collection/` (`build_native_sims.py`, `collect_valid.py`, `collect_malware.py`).

### Сценарий 2: Построение датасета

```bash
python3 src/build_dataset.py \
  --traces-root data/collected_traces \
  --output-dir out
```
Создаёт `out/features.parquet`, `out/features_network.parquet` и `out/report.md` (горизонты `2`, `5`, `10` и `30` секунд).

### Сценарий 3: Обучение моделей

Оптимизация `pr_auc` (50 итераций Optuna) и калибровка порога $T^*_{edr}$ с бюджетом ложных срабатываний `--max-fpr 0.01`:
```bash
for h in 5 10 30; do
  python3 src/train.py --horizon "$h" --metric pr_auc --n-trials 50 --max-fpr 0.01
done
```
Основные параметры `src/train.py`: `--data-path` (`out/features.parquet`), `--horizon` (`{2,5,10,30}`), `--n-trials`, `--n-splits` (`5`), `--metric` (`{roc_auc,f1,pr_auc}`, по умолчанию `pr_auc`), `--max-fpr` (по умолчанию `0.02`), `--output-dir` (`out/models`).

### Сценарий 4: Боевой запуск онлайн-детектора

От имени Администратора Windows:
```powershell
python src\run_orchestrator.py `
  --monitor-cmd "SyscallMonitor\bin\Release\net8.0\SyscallMonitor.exe" `
  --horizons 5 10 30
```
Вердикты и тайминги пишутся в `out/audit.jsonl`, общий лог — в `out/orchestrator.log`.

### Сценарий 5: Локальное тестирование в Mock-режиме

```bash
# Встроенный эмулятор дроппера
python3 src/run_orchestrator.py --mock-mode --bypass-admin-check --horizons 5 10 30

# Воспроизведение готовой трассы
python3 src/run_orchestrator.py --mock-mode --bypass-admin-check \
  --mock-trace data/collected_traces/valid/valid_py_sqlite_01.jsonl
```

Основные параметры `src/run_orchestrator.py`: `--horizons` (`5.0 10.0 30.0`), `--horizon`, `--threshold` (по умолчанию загружается $T^*_{edr}$ из `metrics_horizon_{H}s.json`), `--traces-path` (`traces.jsonl`), `--monitor-cmd`, `--audit-log` (`out/audit.jsonl`), `--log-file` (`out/orchestrator.log`), `--timer-interval` (`0.5`), `--bypass-admin-check`, `--mock-mode`, `--mock-trace`, `--mock-speedup` (`1.0`), `--process-ttl` (`300.0`).

---

## 7. Тестирование и качество кода

```bash
# Полный прогон тестов (107 тестов)
pytest

# Тесты с покрытием оркестратора
pytest --cov=src.orchestrator --cov-report=term-missing

# Линтинг, форматирование и проверка типов
ruff check src tests benchmarks scripts/data_collection
ruff format --check src tests benchmarks scripts/data_collection
mypy src tests benchmarks scripts/data_collection
```

В CI (`.github/workflows/python-quality.yml`, `.github/workflows/tests.yml`) проверки выполняются на Ubuntu и Windows. При отсутствии обученных моделей в репозитории фикстуры в [`tests/conftest.py`](tests/conftest.py) автоматически генерируют синтетические артефакты для тестов.

---

## 8. Офлайн-бенчмарки и микро-профилирование

### Микро-бенчмарки узлов конвейера (pytest-benchmark)

```bash
pytest tests/test_benchmark.py --benchmark-columns=min,mean,stddev,median,max,ops --benchmark-sort=mean
```

| Узел конвейера | Min | Среднее | Медиана ($p50$) | Throughput (OPS) |
|---|---|---|---|---|
| **Хантинг дерева процессов** | `0.92 мкс` | `1.05 мкс` | **`1.04 мкс`** | **`955,428 ops/s`** |
| **Инференс модели XGBoost** | `60.83 мкс` | `77.36 мкс` | **`74.79 мкс`** | **`12,927 ops/s`** |
| **Парсинг JSON (батч 200 событий)** | `132.71 мкс` | `140.63 мкс` | **`139.79 мкс`** | **`7,111 батчей/с`** |
| **Реестр (батч 100 событий)** | `208.54 мкс` | `220.30 мкс` | **`219.37 мкс`** | **`4,539 батчей/с`** |
| **Извлечение признаков (50 событий)** | `1.45 мс` | `1.52 мс` | **`1.51 мс`** | **`658 процессов/с`** |
| **Сквозной цикл E2E Tick** | `1.87 мс` | `1.94 мс` | **`1.93 мс`** | **`514 процессов/с`** |
| **Извлечение признаков (500 событий)** | `3.11 мс` | `3.19 мс` | **`3.20 мс`** | **`313 процессов/с`** |

### Сквозной каскадный бенчмарк на трассах (`benchmark.py`)

Потоковый replay сырых JSONL-трасс с регистрацией процессов и оценкой каскада (`out/benchmark_report.md`):
```bash
python3 src/benchmark.py --traces traces.jsonl --max-events-per-trace 100000
```

### Out-of-Fold метрики моделей по горизонтам

Актуальные 5-fold `StratifiedGroupKFold` метрики при оптимизации `pr_auc` (50 итераций Optuna) и калибровке порога $T^*_{edr}$ с бюджетом `--max-fpr 0.01` (`80` признаков, по данным `out/models/metrics_horizon_{5,10,30}s.json`):

| Горизонт | Выборка (`benign` / `malware`) | Порог $T^*_{edr}$ | `ROC-AUC` | `PR-AUC` | `Precision` | `Recall` | `F1` | Матрица ошибок (`TN / FP / FN / TP`) |
|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **5s** | `404` (`337` / `67`) | `0.6459` | `0.9797` | `0.9425` | `0.9811` | `0.7761` | `0.8667` | `336 / 1 / 15 / 52` |
| **10s** | `330` (`263` / `67`) | `0.7621` | `0.9690` | `0.9375` | `0.9556` | `0.6418` | `0.7679` | `261 / 2 / 24 / 43` |
| **30s** | `301` (`234` / `67`) | `0.8208` | `0.9743` | `0.9454` | `0.9583` | `0.6866` | `0.8000` | `232 / 2 / 21 / 46` |

---

## 9. Системный бенчмарк-стенд (Live Windows 11)

Системный стенд (`benchmarks/run_benchmark.py`) проверяет детектор в реальной ОС Windows 11 с `SyscallMonitor.exe`, эталонной нагрузкой `MacroWorkload` (`benchmarks/workload.py`) и безопасными имитационными сценариями (`benchmarks/scenarios/`). Итоговые отчёты и графики автоматически формируются через `benchmarks/reporting/` и `benchmarks/generate_report.py`, а разбор решений конкретных PID выполняется через `benchmarks/diagnose_shap.py`.

### Сценарии проверки (`S1–S7`, `B1–B2`)

Все сценарии работают в изолированной песочнице (`--sandbox-dir`, по умолчанию `C:\BenchSandbox`), используют инертные заглушки, префикс `SyscallBench_` в реестре и loopback-запросы:

| ID | Категория | Ожид. рубеж | MITRE ATT&CK | Поведение |
|---|---|---:|---|---|
| `S1_dropper_persistence` | malware | `5s` | `T1059.001`, `T1059.003`, `T1105`, `T1547.001` | Файлы-пустышки, запуск штатных утилит, локальная загрузка и тестовое значение Run |
| `S2_delayed_evasion_10s` | malware | `10s` | `T1497.003`, `T1059.001`, `T1059.003`, `T1547.001` | Пауза 6.5 с перед активной фазой и записью тестового ключа Run |
| `S3_delayed_evasion_30s` | malware | `30s` | `T1497.003`, `T1059.001`, `T1105`, `T1547.001` | Пауза 13 с перед активной фазой, файлами-пустышками и записью ключа Run |
| `S4_ransomware_sim` | malware | `5s` | `T1486`, `T1059.001` | Обратимое XOR-шифрование и переименование 500 decoy-файлов в песочнице |
| `S5_tampering_recon` | malware | `5s` | `T1562.001`, `T1082`, `T1057`, `T1087.001` | Тестовая запись в HKCU-ветку политики Defender (`tamper_defender_policy_hkcu`), чтение настроек и 5 разведывательных команд (`whoami`, `tasklist`, `systeminfo`, `net user`, `ipconfig`) |
| `S6_orphan_tree` | malware | `5s` | `T1059.003`, `T1059.001`, `T1547.001` | Корень завершается раньше дочернего процесса, продолжающего активность |
| `S7_slow_and_low_boundary` | boundary | — | `T1497.003` | Ожидание 34 с перед активной фазой (за пределами окна каскада `30s`) |
| `B1_benign_archive_build` | benign | — | — | Создание и распаковка архива с текстовыми файлами, копирование файлов |
| `B2_benign_python_workload` | benign | — | — | Локальная нагрузка JSON/CSV, дочерние процессы и запросы к loopback HTTP |

### Фазы стенда и отчётность

`benchmarks/run_benchmark.py` сохраняет результаты в `out/benchmarks/run_YYYYMMDD_HHMMSS/`:
- `baseline`: замер покоя (`60s` в полном прогоне) и `MacroWorkload` без детектора (`baseline/idle_metrics.csv`, `baseline/macro_workload.json`).
- `overhead`: аналогичные замеры при активном `Orchestrator` + `SyscallMonitor.exe` (`overhead/idle_metrics.csv`, `overhead/macro_workload.json`, `overhead/traces_stats.json`).
- `scenarios`: live-прогон `S1–S7`, `B1–B2` с профилированием `ResourceProfiler` (`0.5s`) и фиксацией `timings_ms` (`scenarios/attacks_metrics.csv`, `scenarios/runs_raw.json`, `scenarios/audit.jsonl`, `scenarios/traces_stats.json`). При `--keep-traces` сохраняются `traces.jsonl`.

После завершения прогона `benchmarks/reporting/` формирует `summary.json`, `system_benchmark_report.md` и 4 графика в `charts/`: `overhead_comparison.png`, `latency_breakdown.png`, `scenarios_ttn_and_damage.png`, `ram_stability.png`.

### Команды запуска, перегенерации отчёта и SHAP-диагностики

```powershell
# Полный зачётный прогон (5 повторов + 1 прогревочный) с сохранением трасс
python -m benchmarks.run_benchmark `
  --phases baseline overhead scenarios `
  --runs 5 `
  --warmup-runs 1 `
  --keep-traces

# Быстрый smoke-прогон
python -m benchmarks.run_benchmark --smoke

# Одиночный запуск сценария
python -m benchmarks.run_scenario --scenario S4_ransomware_sim --sandbox-dir C:\BenchSandbox
```

```bash
# Перегенерация отчёта, графиков и summary.json по готовому каталогу прогона
python3 -m benchmarks.generate_report out/benchmarks/run_20261204_213312

# Глобальная сводка важности признаков моделей
python3 benchmarks/diagnose_shap.py --models-dir out/models

# Локальный TreeSHAP-разбор конкретного PID и его потомков на трассе прогона
python3 benchmarks/diagnose_shap.py \
  --models-dir out/models \
  --traces out/benchmarks/run_20261204_213312/scenarios/traces.jsonl \
  --pid 5492 \
  --horizon 10 \
  --include-descendants
```

### Результаты live-бенчмарка (`run_20261204_213312`)

**Стенд:** `Windows-11-10.0.26200-SP0`, 6 CPU (6 логических / 6 физических), 8173 МБ RAM, Python 3.14.7, 5 зачётных повторов + 1 прогревочный, калиброванные пороги $T^*_{edr}$: `5s = 0.6459`, `10s = 0.7621`, `30s = 0.8208`.

- **Детекция и сдерживание ущерба:**
  - Активные атаки `S1–S6`: **`30/30` (`100.0%`)**; `S1`, `S2`, `S3`, `S4`, `S6` перехвачены на целевых горизонтах, `S5_tampering_recon` стабильно блокируется на `10s` (`proba = 0.7732`, `5/5`).
  - Ложные срабатывания: **`0%` FP** на `B1`/`B2` (`0/10`) и **0** фоновых системных FP в `audit.jsonl`.
  - Зачистка деревьев процессов: **100%** на всех сценариях; граничный `S7_slow_and_low_boundary` (`sleep = 34 с`) дал `5/5` ожидаемых пропусков за пределами окна `30s`.
  - Предотвращение ущерба: `S1_dropper_persistence` — `0` сброшенных файлов (`TTN p50 = 5.29 с`); `S4_ransomware_sim` — спасено **`59.8%`** файлов (`299 / 500`, `TTN p50 = 5.33 с`).
- **Разбивка задержек (30 зачётных детекций, `p50 / p95`):**
  - `Scheduling Jitter`: `133.68 / 438.68 мс`
  - `Tree Hunt`: `24.29 / 32.35 мс`
  - `Feature Extraction`: `31.39 / 45.70 мс`
  - `XGBoost Inference`: `0.59 / 1.13 мс`
  - `Response Kill`: `69.49 / 87.38 мс`
  - `Total Eval Internal`: `128.07 / 164.55 мс`
  - `Задержка сверх рубежа`: `372.9 мс` (`p50`), медианный `External TTN = 10.48 с`.
- **Системные накладные расходы:**
  - `MacroWorkload` (`N=5`): `16.053 с → 16.808 с` (`+4.70%` p50 / `+4.34%` mean) при нагрузке `3995.2 EPS` (`overhead/traces.jsonl` `46.18 МБ/мин`).
  - `SyscallMonitor.exe`: CPU `mean = 0.10%` (`Idle`) / `0.36%` (`Active`), RAM `p50 = 45.1 МБ` (`Idle`) / `48.4 МБ` (`Active`, пик `95.5 МБ`).
  - `Orchestrator (python)`: CPU `mean = 0.20%` (`Idle`) / `3.01%` (`Active`), RAM `p50 = 164.8 МБ` (`Idle`) / `217.7 МБ` (`Active`, пик `479.5 МБ`, тренд `+17.10 МБ/мин`).

![Сравнение накладных расходов](docs/assets/overhead_comparison.png)

![Разбивка задержек](docs/assets/latency_breakdown.png)

![TTN и сдерживание ущерба по сценариям](docs/assets/scenarios_ttn_and_damage.png)

![Стабильность памяти в фазе сценариев](docs/assets/ram_stability.png)
