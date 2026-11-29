from pathlib import Path

files = [
    Path('src/run_orchestrator.py'),
    Path('src/orchestrator/__init__.py'),
    Path('src/orchestrator/__main__.py'),
    Path('src/orchestrator/config.py'),
    Path('src/orchestrator/elevation.py'),
    Path('src/orchestrator/supervisor.py'),
    Path('src/orchestrator/ingestion.py'),
    Path('src/orchestrator/registry.py'),
    Path('src/orchestrator/features_adapter.py'),
    Path('src/orchestrator/inference.py'),
    Path('src/orchestrator/scheduler.py'),
    Path('src/orchestrator/response.py'),
    Path('src/orchestrator/audit.py'),
    Path('src/orchestrator/mock_monitor.py'),
    Path('src/orchestrator/main.py'),
]

descriptions = {
    'src/run_orchestrator.py': 'Точка входа запуска онлайн-оркестратора из командной строки.',
    'src/orchestrator/__init__.py': 'Инициализация пакета orchestrator и экспорт ключевых классов.',
    'src/orchestrator/__main__.py': 'Модульная точка входа при запуске через python -m src.orchestrator.',
    'src/orchestrator/config.py': 'Парсинг аргументов командной строки и валидация конфигурации OrchestratorConfig.',
    'src/orchestrator/elevation.py': 'Проверка прав администратора Windows (IsUserAnAdmin) или root на Unix.',
    'src/orchestrator/supervisor.py': 'Watchdog-супервизор для запуска, контроля и автоперезапуска C# SyscallMonitor.',
    'src/orchestrator/ingestion.py': 'Потоковый асинхронный воркер tail -f для непрерывного чтения traces.jsonl с обработкой ротации.',
    'src/orchestrator/registry.py': 'Потокобезопасный in-memory реестр процессов, буфер out-of-order событий и сборка дерева потомков.',
    'src/orchestrator/features_adapter.py': 'Адаптер выравнивания схемы признаков окна процесса под порядок колонок XGBoost.',
    'src/orchestrator/inference.py': 'Загрузчик моделей XGBoost для нескольких горизонтов и каскадный расчет вероятностей.',
    'src/orchestrator/scheduler.py': 'Каскадный планировщик проверки рубежей (5s -> 10s -> 30s) и отправки кандидатов на инференс.',
    'src/orchestrator/response.py': 'Механизм немедленного принудительного завершения дерева процессов (taskkill / SIGKILL).',
    'src/orchestrator/audit.py': 'Потокобезопасный аудит-логер решений оркестратора в файл JSONL.',
    'src/orchestrator/mock_monitor.py': 'Эмулятор генерации/воспроизведения событий для отладки без Windows ETW драйвера.',
    'src/orchestrator/main.py': 'Координатор Orchestrator, связывающий все подсистемы в единый жизненный цикл.',
}

out_lines = []
out_lines.append('# Исходный код онлайн-оркестратора (Orchestrator)\n')
out_lines.append('Сборник всех модулей пакета `src/orchestrator/` и точки входа `src/run_orchestrator.py`.\n')
out_lines.append('## Содержание\n')

for f in files:
    anchor = str(f).replace('/', '').replace('.', '').replace('_', '-').lower()
    desc = descriptions.get(str(f), '')
    out_lines.append(f'- [{f}](#{anchor}) — {desc}')

out_lines.append('\n---\n')

for f in files:
    anchor = str(f).replace('/', '').replace('.', '').replace('_', '-').lower()
    desc = descriptions.get(str(f), '')
    code = f.read_text(encoding='utf-8')
    out_lines.append(f'## {f}\n')
    out_lines.append(f'> **Назначение**: {desc}\n')
    out_lines.append('```python')
    out_lines.append(code.rstrip())
    out_lines.append('```\n')
    out_lines.append('---\n')

out_path = Path('orchestrator_code.md')
out_path.write_text('\n'.join(out_lines), encoding='utf-8')
print(f'Successfully saved {out_path} ({out_path.stat().st_size} bytes, {len(files)} files)')
