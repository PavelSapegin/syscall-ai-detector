"""Clean benign (valid) ETW trace collector with long-lived root processes."""

from __future__ import annotations

import argparse
import contextlib
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.data_collection.common import (
    ManifestStore,
    is_admin,
    resolve_monitor_exe,
    safe_rmtree,
    start_monitor,
    stop_monitor_gracefully,
    validate_valid_trace,
)

logging.basicConfig(
    level=logging.INFO, format="[%(asctime)s] %(levelname)s - %(message)s"
)
logger = logging.getLogger("collect_valid")


@dataclass
class ValidTask:
    """Single benign trace collection session specification."""

    name: str
    category: str
    launch: Callable[[Path], list[subprocess.Popen[bytes]]]
    cleanup: Callable[[Path], None] | None = None


def _valid_temp_dir(suffix: str) -> Path:
    return Path(tempfile.gettempdir()) / f"ValidTrain_{suffix}"


def _valid_appdata_dir(suffix: str) -> Path:
    base = Path(os.environ.get("APPDATA", str(Path.home() / "AppData" / "Roaming")))
    return base / f"ValidTrain_{suffix}"


def _valid_docs_dir(suffix: str) -> Path:
    return Path.home() / "Documents" / f"ValidTrain_{suffix}"


def _spawn_py(code: str, cwd: Path | None = None) -> subprocess.Popen[bytes]:
    return subprocess.Popen(  # noqa: S603
        [sys.executable, "-c", code],
        cwd=str(cwd) if cwd else None,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _spawn_ps(script: str, cwd: Path | None = None) -> subprocess.Popen[bytes]:
    return subprocess.Popen(  # noqa: S603
        [  # noqa: S607
            "powershell.exe",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ],
        cwd=str(cwd) if cwd else None,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _spawn_cmd(script: str, cwd: Path | None = None) -> subprocess.Popen[bytes]:
    return subprocess.Popen(  # noqa: S603
        ["cmd.exe", "/c", script],  # noqa: S607
        cwd=str(cwd) if cwd else None,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _native_exe(name: str) -> Path:
    exe = f"{name}.exe" if sys.platform == "win32" else name
    return (
        Path(__file__).resolve().parent
        / "native_sims"
        / name
        / "bin"
        / "Release"
        / "net8.0"
        / exe
    )


def _cleanup_valid_dirs(dirs: list[Path]) -> None:
    for d in dirs:
        with contextlib.suppress(ValueError):
            safe_rmtree(d, required_prefixes=("ValidTrain_",))


def _build_auto_tasks() -> list[ValidTask]:
    tasks: list[ValidTask] = []

    # 1. valid_py_sqlite_01
    def _py_sqlite(w: Path) -> list[subprocess.Popen[bytes]]:
        t = _valid_temp_dir("py_sqlite")
        t.mkdir(parents=True, exist_ok=True)
        code = (
            "import json, sqlite3, time; from pathlib import Path; "  # noqa: S608
            f"d=Path(r'{t}'); db=sqlite3.connect(d/'app.db'); "
            "db.execute('CREATE TABLE IF NOT EXISTS logs(id INT, msg TEXT)'); "
            "t0=time.monotonic()\n"
            "for i in range(72):\n"
            "  db.execute("
            "'INSERT INTO logs VALUES (?, ?)', (i, f'entry_{i}')); "
            "  db.commit(); "
            "  (d/f'rep_{i%5}.json').write_text(json.dumps({'i':i})); "
            "  time.sleep(0.5)\n"
        )
        return [_spawn_py(code, w)]

    tasks.append(
        ValidTask(
            "valid_py_sqlite_01",
            "python_dev",
            _py_sqlite,
            lambda _w: _cleanup_valid_dirs([_valid_temp_dir("py_sqlite")]),
        )
    )

    # 2. valid_py_multiproc_01
    def _py_multiproc(w: Path) -> list[subprocess.Popen[bytes]]:
        t = _valid_temp_dir("py_multiproc")
        t.mkdir(parents=True, exist_ok=True)
        worker_script = t / "mp_worker.py"
        code = (
            "import hashlib, multiprocessing as mp, time\n"
            "from pathlib import Path\n\n"
            "def worker(idx: int) -> None:\n"
            f"    d = Path(r'{t}')\n"
            "    for _ in range(38):\n"
            "        tmp = d / f'w_{idx}.tmp'\n"
            "        tmp.write_bytes(b'data' * 2048)\n"
            "        hashlib.sha256(tmp.read_bytes()).hexdigest()\n"
            "        tmp.replace(d / f'w_{idx}.dat')\n"
            "        time.sleep(1.0)\n\n"
            "if __name__ == '__main__':\n"
            "    ps = [mp.Process(target=worker, args=(i,)) for i in range(3)]\n"
            "    for p in ps:\n"
            "        p.start()\n"
            "    for p in ps:\n"
            "        p.join()\n"
        )
        worker_script.write_text(code, encoding="utf-8")
        return [
            subprocess.Popen(  # noqa: S603
                [sys.executable, str(worker_script)], cwd=str(w)
            )
        ]

    tasks.append(
        ValidTask(
            "valid_py_multiproc_01",
            "python_dev",
            _py_multiproc,
            lambda _w: _cleanup_valid_dirs([_valid_temp_dir("py_multiproc")]),
        )
    )

    # 3. valid_py_http_01
    def _py_http(w: Path) -> list[subprocess.Popen[bytes]]:
        code = (
            "import http.server, threading, time, urllib.request\n"
            "class H(http.server.BaseHTTPRequestHandler):\n"
            "  def do_GET(self): "
            "self.send_response(200); self.end_headers(); "
            "self.wfile.write(b'ok')\n"
            "  def log_message(self,*a): pass\n"
            "srv=http.server.ThreadingHTTPServer(('127.0.0.1',0),H)\n"
            "threading.Thread(target=srv.serve_forever,daemon=True).start()\n"
            "url=f'http://127.0.0.1:{srv.server_port}/'\n"
            "for _ in range(36): "
            "urllib.request.urlopen(url,timeout=2).read(); time.sleep(1.0)\n"
            "srv.shutdown()\n"
        )
        return [_spawn_py(code, w)]

    tasks.append(ValidTask("valid_py_http_01", "python_dev", _py_http))

    # 4. valid_py_devtools_01
    def _py_devtools(w: Path) -> list[subprocess.Popen[bytes]]:
        t = _valid_temp_dir("py_devtools")
        t.mkdir(parents=True, exist_ok=True)
        (t / "mod.py").write_text(
            "def add(a, b):\n    return a + b\n", encoding="utf-8"
        )
        code = (
            "import py_compile, subprocess, sys, time; from pathlib import Path\n"
            f"d=Path(r'{t}')\n"
            "for _ in range(18):\n"
            "  py_compile.compile(str(d/'mod.py'), doraise=True)\n"
            "  subprocess.run([sys.executable,'-c',"
            "'import mod; assert mod.add(1,2)==3'], cwd=str(d), check=True)\n"
            "  time.sleep(2.0)\n"
        )
        return [_spawn_py(code, w)]

    tasks.append(
        ValidTask(
            "valid_py_devtools_01",
            "python_dev",
            _py_devtools,
            lambda _w: _cleanup_valid_dirs([_valid_temp_dir("py_devtools")]),
        )
    )

    # 5. valid_py_userdocs_01
    def _py_userdocs(w: Path) -> list[subprocess.Popen[bytes]]:
        d = _valid_docs_dir("py_userdocs")
        d.mkdir(parents=True, exist_ok=True)
        for i in range(10):
            (d / f"src_{i:02d}.txt").write_text(f"legit doc {i}\n", encoding="utf-8")
        code = (
            "import time; from pathlib import Path\n"
            f"d=Path(r'{d}')\n"
            "for i in range(36):\n"
            "  txt=''.join(p.read_text() for p in d.glob('src_*.txt'))\n"
            "  (d/f'report_{i%4}.csv').write_text(f'len,{len(txt)}\\n')\n"
            "  time.sleep(1.0)\n"
        )
        return [_spawn_py(code, w)]

    tasks.append(
        ValidTask(
            "valid_py_userdocs_01",
            "python_dev",
            _py_userdocs,
            lambda _w: _cleanup_valid_dirs([_valid_docs_dir("py_userdocs")]),
        )
    )

    # 6. valid_py_mixed_01
    def _py_mixed(w: Path) -> list[subprocess.Popen[bytes]]:
        return [*_py_sqlite(w), *_py_http(w)]

    tasks.append(
        ValidTask(
            "valid_py_mixed_01",
            "python_dev",
            _py_mixed,
            lambda _w: _cleanup_valid_dirs([_valid_temp_dir("py_sqlite")]),
        )
    )

    # 7. valid_ps_archive_01
    def _ps_archive(w: Path) -> list[subprocess.Popen[bytes]]:
        t = _valid_temp_dir("ps_archive")
        t.mkdir(parents=True, exist_ok=True)
        for i in range(30):
            (t / f"item_{i:02d}.txt").write_text("data\n" * 50, encoding="utf-8")
        script = (
            f"$d='{t}'; $out='{t}\\out'; "
            "New-Item -ItemType Directory -Force $out | Out-Null; "
            "for($i=0;$i -lt 12;$i++){ "
            'Compress-Archive -Path "$d\\item_*.txt" '
            '-DestinationPath "$d\\a.zip" -Force; '
            'Expand-Archive -Path "$d\\a.zip" -DestinationPath $out -Force; '
            "Start-Sleep -Seconds 2 }"
        )
        return [_spawn_ps(script, w)]

    tasks.append(
        ValidTask(
            "valid_ps_archive_01",
            "ps_cmd",
            _ps_archive,
            lambda _w: _cleanup_valid_dirs([_valid_temp_dir("ps_archive")]),
        )
    )

    # 8. valid_ps_docs_archive_01
    def _ps_docs_archive(w: Path) -> list[subprocess.Popen[bytes]]:
        d = _valid_docs_dir("ps_docs_archive")
        d.mkdir(parents=True, exist_ok=True)
        for i in range(25):
            (d / f"doc_{i:02d}.txt").write_text("report\n" * 40, encoding="utf-8")
        script = (
            f"$d='{d}'; "
            "for($i=0;$i -lt 12;$i++){ "
            'Compress-Archive -Path "$d\\doc_*.txt" '
            '-DestinationPath "$d\\backup.zip" -Force; '
            "Start-Sleep -Seconds 3 }"
        )
        return [_spawn_ps(script, w)]

    tasks.append(
        ValidTask(
            "valid_ps_docs_archive_01",
            "ps_cmd",
            _ps_docs_archive,
            lambda _w: _cleanup_valid_dirs([_valid_docs_dir("ps_docs_archive")]),
        )
    )

    # 9. valid_ps_admin_01
    def _ps_admin(w: Path) -> list[subprocess.Popen[bytes]]:
        t = _valid_temp_dir("ps_admin")
        t.mkdir(parents=True, exist_ok=True)
        script = (
            f"$log='{t}\\admin.log'; "
            "for($i=0;$i -lt 18;$i++){ "
            "Get-Process | Select-Object -First 20 | Out-File $log -Append; "
            "Get-ChildItem $env:TEMP | Select-String 'ValidTrain' | Out-Null; "
            "Start-Sleep -Seconds 2 }"
        )
        return [_spawn_ps(script, w)]

    tasks.append(
        ValidTask(
            "valid_ps_admin_01",
            "ps_cmd",
            _ps_admin,
            lambda _w: _cleanup_valid_dirs([_valid_temp_dir("ps_admin")]),
        )
    )

    # 10. valid_cmd_copy_01
    def _cmd_copy(w: Path) -> list[subprocess.Popen[bytes]]:
        src = _valid_temp_dir("cmd_copy_src")
        dst = _valid_temp_dir("cmd_copy_dst")
        src.mkdir(parents=True, exist_ok=True)
        dst.mkdir(parents=True, exist_ok=True)
        for i in range(20):
            (src / f"f_{i:02d}.txt").write_text("copy payload\n", encoding="utf-8")
        script = (
            f"for /L %i in (1,1,20) do ("
            f'robocopy "{src}" "{dst}" /NJH /NJS > nul & '
            f'dir "{dst}" | findstr f_ > nul & '
            "ping -n 3 127.0.0.1 > nul)"
        )
        return [_spawn_cmd(script, w)]

    tasks.append(
        ValidTask(
            "valid_cmd_copy_01",
            "ps_cmd",
            _cmd_copy,
            lambda _w: _cleanup_valid_dirs(
                [_valid_temp_dir("cmd_copy_src"), _valid_temp_dir("cmd_copy_dst")]
            ),
        )
    )

    # 11. valid_git_workflow_01
    def _git_workflow(w: Path) -> list[subprocess.Popen[bytes]]:
        t = _valid_temp_dir("git_workflow")
        t.mkdir(parents=True, exist_ok=True)
        if shutil.which("git"):
            script = (
                f'cd /d "{t}" & git init > nul & '
                "git config user.email bench@local & git config user.name Bench & "
                "for /L %i in (1,1,13) do ("
                "echo line %i >> notes.txt & git add notes.txt & "
                'git commit -m "iter %i" > nul & git status > nul & '
                "git log -n 3 > nul & ping -n 4 127.0.0.1 > nul)"
            )
        else:
            script = (
                f'cd /d "{t}" & '
                "for /L %i in (1,1,20) do ("
                "echo line %i >> notes.txt & findstr line notes.txt > nul & "
                "ping -n 3 127.0.0.1 > nul)"
            )
        return [_spawn_cmd(script, w)]

    tasks.append(
        ValidTask(
            "valid_git_workflow_01",
            "ps_cmd",
            _git_workflow,
            lambda _w: _cleanup_valid_dirs([_valid_temp_dir("git_workflow")]),
        )
    )

    # 12. valid_dotnet_build_01
    def _dotnet_build(w: Path) -> list[subprocess.Popen[bytes]]:
        t = _valid_temp_dir("dotnet_build")
        t.mkdir(parents=True, exist_ok=True)
        (t / "MiniApp.csproj").write_text(
            '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>'
            "<OutputType>Exe</OutputType><TargetFramework>net8.0</TargetFramework>"
            "</PropertyGroup></Project>\n",
            encoding="utf-8",
        )
        (t / "Program.cs").write_text(
            'Console.WriteLine("ValidTrain");\n', encoding="utf-8"
        )
        script = (
            f"for($i=0;$i -lt 6;$i++){{ "
            f"dotnet build '{t / 'MiniApp.csproj'}' --no-restore | Out-Null; "
            "Start-Sleep -Seconds 5 }"
        )
        return [_spawn_ps(script, w)]

    tasks.append(
        ValidTask(
            "valid_dotnet_build_01",
            "native_build",
            _dotnet_build,
            lambda _w: _cleanup_valid_dirs([_valid_temp_dir("dotnet_build")]),
        )
    )

    # 13. valid_native_backup_01
    def _native_backup(w: Path) -> list[subprocess.Popen[bytes]]:
        src = _valid_docs_dir("backup_src")
        dst = _valid_docs_dir("backup_dst")
        src.mkdir(parents=True, exist_ok=True)
        for i in range(15):
            (src / f"doc_{i:02d}.txt").write_text(
                "backup data\n" * 20, encoding="utf-8"
            )
        exe = _native_exe("BenignBackupTool")
        return [
            subprocess.Popen(  # noqa: S603
                [
                    str(exe),
                    "--source-dir",
                    str(src),
                    "--dest-dir",
                    str(dst),
                    "--duration-sec",
                    "38",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        ]

    tasks.append(
        ValidTask(
            "valid_native_backup_01",
            "native_build",
            _native_backup,
            lambda _w: _cleanup_valid_dirs(
                [_valid_docs_dir("backup_src"), _valid_docs_dir("backup_dst")]
            ),
        )
    )

    # 14. valid_native_indexer_01
    def _native_indexer(w: Path) -> list[subprocess.Popen[bytes]]:
        src = _valid_temp_dir("indexer_src")
        src.mkdir(parents=True, exist_ok=True)
        for i in range(25):
            (src / f"idx_{i:02d}.txt").write_text("index me\n", encoding="utf-8")
        exe = _native_exe("BenignReportIndexer")
        return [
            subprocess.Popen(  # noqa: S603
                [str(exe), "--source-dir", str(src), "--duration-sec", "38"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        ]

    tasks.append(
        ValidTask(
            "valid_native_indexer_01",
            "native_build",
            _native_indexer,
            lambda _w: _cleanup_valid_dirs(
                [
                    _valid_temp_dir("indexer_src"),
                    _valid_temp_dir("Indexer"),
                    _valid_appdata_dir("Indexer"),
                ]
            ),
        )
    )

    # 15. valid_mixed_dev_01
    def _mixed_dev(w: Path) -> list[subprocess.Popen[bytes]]:
        return [*_native_indexer(w), *_py_devtools(w), *_ps_admin(w)]

    tasks.append(
        ValidTask(
            "valid_mixed_dev_01",
            "native_build",
            _mixed_dev,
            lambda _w: _cleanup_valid_dirs(
                [
                    _valid_temp_dir("indexer_src"),
                    _valid_temp_dir("Indexer"),
                    _valid_appdata_dir("Indexer"),
                    _valid_temp_dir("py_devtools"),
                    _valid_temp_dir("ps_admin"),
                ]
            ),
        )
    )

    return tasks


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Collect clean valid ETW traces")
    parser.add_argument("--monitor-exe", type=Path, default=None)
    parser.add_argument(
        "--output-dir", type=Path, default=Path(r"C:\Dataset_Traces_Valid_New")
    )
    parser.add_argument("--mode", choices=["auto", "manual", "all"], default="auto")
    parser.add_argument("--manual-sessions", type=int, default=3)
    parser.add_argument("--manual-duration", type=float, default=150.0)
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.dry_run and not is_admin():
        raise SystemExit("Administrator privileges are required to run ETW collection.")

    monitor_exe = None if args.dry_run else resolve_monitor_exe(args.monitor_exe)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    manifest = ManifestStore(args.output_dir / "manifest.json")

    if args.mode in ("auto", "all"):
        for task in _build_auto_tasks():
            if args.resume and manifest.is_completed(task.name):
                logger.info("[SKIP - RESUME] %s", task.name)
                continue
            if args.dry_run:
                logger.info("[DRY-RUN] Would collect %s (%s)", task.name, task.category)
                continue

            out_path = args.output_dir / f"{task.name}.jsonl"
            work_dir = _valid_temp_dir(f"Work_{task.name}")
            work_dir.mkdir(parents=True, exist_ok=True)

            if monitor_exe is None:
                raise RuntimeError("Missing monitor_exe")
            out_path.unlink(missing_ok=True)
            mon_proc = start_monitor(monitor_exe, out_path, warmup_s=2.0)
            children: list[subprocess.Popen[bytes]] = []
            try:
                children = task.launch(work_dir)
                for p in children:
                    with contextlib.suppress(subprocess.TimeoutExpired):
                        p.wait(timeout=55.0)
                    if p.poll() is None:
                        p.kill()
                time.sleep(2.0)
            finally:
                stop_monitor_gracefully(mon_proc, out_path, monitor_exe)

            val = validate_valid_trace(out_path, min_long_roots=1, min_lifetime_s=30.0)
            status = "OK" if val["valid"] else "INVALID"
            manifest.record(
                task.name,
                {"status": status, "mode": "auto", "trace_file": str(out_path), **val},
            )
            logger.info(
                "[%s] %s | long_roots=%d | events=%d",
                status,
                task.name,
                val["long_roots"],
                val["total_events"],
            )
            if task.cleanup:
                task.cleanup(work_dir)
            _cleanup_valid_dirs([work_dir])

    if args.mode in ("manual", "all"):
        for idx in range(1, args.manual_sessions + 1):
            name = f"valid_manual_{idx:02d}"
            if args.resume and manifest.is_completed(name):
                logger.info("[SKIP - RESUME] %s", name)
                continue
            if args.dry_run:
                logger.info("[DRY-RUN] Would collect manual session %s", name)
                continue

            out_path = args.output_dir / f"{name}.jsonl"
            if monitor_exe is None:
                raise RuntimeError("Missing monitor_exe")
            out_path.unlink(missing_ok=True)
            mon_proc = start_monitor(monitor_exe, out_path, warmup_s=2.0)
            print(
                f"\n=== MANUAL SESSION {idx}/{args.manual_sessions} "
                f"({int(args.manual_duration)}s) ==="
            )
            print(
                "Откройте Проводник, Блокнот, Настройки Windows или Диспетчер задач "
                "и поработайте в системе."
            )
            try:
                remaining = int(args.manual_duration)
                while remaining > 0:
                    print(f"  Осталось: {remaining:3d} с", end="\r", flush=True)
                    step = min(5, remaining)
                    time.sleep(step)
                    remaining -= step
                print()
            finally:
                stop_monitor_gracefully(mon_proc, out_path, monitor_exe)

            val = validate_valid_trace(out_path, min_long_roots=1, min_lifetime_s=30.0)
            status = "OK" if val["valid"] else "INVALID"
            manifest.record(
                name,
                {
                    "status": status,
                    "mode": "manual",
                    "trace_file": str(out_path),
                    **val,
                },
            )
            logger.info("[%s] %s | long_roots=%d", status, name, val["long_roots"])

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
