# Syscall AI Detector — Agent Guidance

Инструкции для работы с репозиторием `syscall-ai-detector`.

## Trigger Patterns

| Запрос | Обязательный порядок действий |
|---|---|
| Правки в `src/`, `benchmarks/`, `tests/`, `scripts/` | Правка → `ruff format --check` → `ruff check` → `mypy` → `pytest` |
| Правки в `SyscallMonitor/` | Правка → `dotnet build -c Release` (на Windows) |
| Правки в `benchmarks/reporting/charts.py` | Подписи на русском (кроме имён компонентов, метрик и ID сценариев) → если `<run_dir>` доступен локально, `python3 -m benchmarks.generate_report <run_dir>` и обновить `docs/assets/*.png`; иначе достаточно правок кода и проверок качества |
| Правки в `src/features.py` или парсинге реестра/ETW | Проверить паритет `train.py` / `FeaturesAdapter` / `diagnose_shap.py` (80 фич и политика `NaN`/`0.0`) |

## Архитектура и ключевые папки

Детектор состоит из C# ETW-коллектора (`SyscallMonitor.exe`) и Python-оркестратора с каскадом окон `[0, 5s] → [0, 10s] → [0, 30s]` на базе XGBoost.

- **Офлайн-контур:** `data/collected_traces/` → `src/build_dataset.py` + `src/features.py` → `out/features.parquet`, `out/features_network.parquet` → `src/train.py` → `out/models/`.
- **Онлайн-контур:** `SyscallMonitor/Program.cs` (`stdout`-пайп) → `src/run_orchestrator.py` (`supervisor.py` → `ingestion.py` → `registry.py` → `scheduler.py` (тик `0.2` с) → `features_adapter.py` → `inference.py` → `response.py` → `audit.py`).

| Путь | Назначение |
|---|---|
| `SyscallMonitor/` | C# ETW-сенсор (`net8.0;net6.0`, `TraceEvent 3.2.6`), вывод JSONL в `--stdout` или `--output` |
| `src/` | `features.py` (80 фич), `build_dataset.py`, `train.py`, `benchmark.py`, `run_orchestrator.py` |
| `src/orchestrator/` | Модули онлайн-детектора и реагирования |
| `benchmarks/` | Live-стенд Windows (`run_benchmark.py`, `run_scenario.py`, `generate_report.py`, `diagnose_shap.py`, `scenarios/`, `reporting/`) |
| `scripts/data_collection/` | Скрипты сбора трасс на VM и C#-симуляторы (`native_sims/`) |
| `tests/` | Юнит-, интеграционные и `pytest-benchmark` тесты; `conftest.py` генерит синтетические модели |
| `docs/assets/` | 4 PNG-графика для `README.md` |
| `data/`, `out/` | Сырые трассы, parquet-датасеты, веса моделей и логи (вне Git) |

## Команды

### Установка и сборка

```bash
# Python 3.10+ (CI: 3.12)
pip install -r requirements.txt
```

```powershell
# SyscallMonitor.exe для Windows 10/11 (.NET 8.0)
dotnet build SyscallMonitor/SyscallMonitor.csproj -c Release

# Автономный бинарник для Windows 7 SP1 (.NET 6.0)
dotnet publish SyscallMonitor/SyscallMonitor.csproj -c Release -f net6.0 -r win-x64 --self-contained -p:PublishSingleFile=true
```

### Запуск контуров

```bash
# Сборка датасета (горизонты 2, 5, 10, 30 с)
python3 src/build_dataset.py --traces-root data/collected_traces --output-dir out

# Обучение и калибровка порога T*_edr
python3 src/train.py --horizon 5 --metric pr_auc --n-trials 50 --max-fpr 0.01

# Локальный запуск оркестратора без ETW (macOS/Linux/dev)
python3 src/run_orchestrator.py --mock-mode --bypass-admin-check --horizons 5 10 30
```

```powershell
# Боевой запуск оркестратора (Windows, от имени Администратора)
python src\run_orchestrator.py --monitor-cmd "SyscallMonitor\bin\Release\net8.0\SyscallMonitor.exe" --horizons 5 10 30

# Полный live-бенчмарк и пересборка отчёта
python -m benchmarks.run_benchmark --phases baseline overhead scenarios --runs 5 --warmup-runs 1
python -m benchmarks.generate_report out\benchmarks\run_YYYYMMDD_HHMMSS
```

### Тесты и проверка качества

```bash
pytest
pytest --cov=src.orchestrator --cov-report=term-missing
pytest tests/test_benchmark.py --benchmark-columns=min,mean,stddev,median,max,ops --benchmark-sort=mean

ruff format --check src tests benchmarks scripts/data_collection
ruff check src tests benchmarks scripts/data_collection
mypy src tests benchmarks scripts/data_collection
```

## Правила и соглашения по коду

- **Стиль и линт (`pyproject.toml`):** `target-version = "py312"`, `line-length = 88`, правила Ruff `E, F, I, UP, B, C4, SIM, RUF, FURB, S, PLW`. Для неизбежных кириллических строк, триггерящих `RUF001`, допустим точечный `# noqa: RUF001`.
- **Типизация (`pyproject.toml`):** `mypy` с `python_version = "3.12"`, `check_untyped_defs = true`, `warn_unused_ignores = true`, `explicit_package_bases = true`.
- **Инварианты признаков:** `80` эталонных фич (`reference_features_horizon_{H}s.json`); единая политика пропусков (`NaN` для статистик интервалов/размеров I/O, `0.0` для счётчиков) в `train.py`, `FeaturesAdapter` и `diagnose_shap.py`. События `TcpIp*` не включаются в основной `features.parquet`; каталог `data/collected_traces/unessecary/` (имя папки намеренное, опечатку в коде не исправлять) исключается.
- **Онлайн-контур и `SyscallMonitor`:** в `SyscallMonitor/Program.cs` любой диагностический/отладочный вывод должен идти строго в `stderr` (`stdout` зарезервирован исключительно под JSONL-события в режиме `--stdout`); в `src/orchestrator/registry.py` не заменять монотонные ETW-часы (`time.monotonic()`) на системный `wall-clock`.
- **Сценарии и тесты:** воркеры в `benchmarks/scenarios/` не должны писать прогресс на диск или в `stdout` (искажает ETW); для `S1`/`S5` используется Windows named `mmap` (`ProgressChannel`). Тесты в CI (`ubuntu-latest` и `windows-latest`) не должны зависеть от файлов в `out/models/` и прав Администратора; Windows-only тесты помечаются `skipif`.
