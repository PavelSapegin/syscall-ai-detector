from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

from benchmarks.scenarios.base import BaseScenario
from benchmarks.scenarios.models import MetricValue, ScenarioMetadata
from benchmarks.scenarios.sandbox import SandboxManager


def _spawn(sandbox: SandboxManager, command: list[str]) -> int | None:
    if os.name != "nt":
        return None
    try:
        process = subprocess.Popen(  # noqa: S603
            command,
            cwd=sandbox.root,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except OSError:
        return None
    sandbox.register_pid(process.pid)
    return process.pid


def _write_payloads(sandbox: SandboxManager, count: int, prefix: str) -> int:
    extensions = (".exe", ".bat", ".vbs", ".ps1")
    for index in range(count):
        name = f"{prefix}_{secrets.token_urlsafe(8)}{extensions[index % 4]}"
        sandbox.write_text(
            f"payloads/{name}",
            "This is inert benchmark data. It is not executable malware.\n",
        )
    return count


def _count_payload_files(sandbox_dir: Path) -> int:
    payloads_dir = sandbox_dir / "payloads"
    if not payloads_dir.exists():
        return 0
    return sum(1 for item in payloads_dir.iterdir() if item.is_file())


class S1DropperPersistence(BaseScenario):
    uses_progress_channel = True
    metadata = ScenarioMetadata(
        "S1_dropper_persistence",
        "Dropper and persistence",
        "malware",
        ["T1059.001", "T1059.003", "T1105", "T1547.001"],
        5.0,
    )

    def setup(self, sandbox_dir: Path) -> None:
        super().setup(sandbox_dir)
        (sandbox_dir / "payload.bin").write_bytes(b"safe local payload\n")

    def run_actions(self, sandbox: SandboxManager) -> dict[str, MetricValue]:
        stages = 6
        files = 0
        for stage in range(stages):
            if stage == 0:
                sandbox.register_run_value("S1", r"cmd.exe /c rem syscall_bench")
                _spawn(
                    sandbox,
                    ["powershell.exe", "-NoProfile", "-Command", "Start-Sleep 1"],
                )
            elif stage == 1:
                _spawn(sandbox, ["cmd.exe", "/c", "echo", "SyscallBench_S1"])
            elif stage == 2:
                url = os.environ.get("SYSCALL_BENCH_HTTP_URL", "http://127.0.0.1:0")
                _spawn(
                    sandbox,
                    [
                        "certutil.exe",
                        "-urlcache",
                        "-split",
                        "-f",
                        url + "/payload.bin",
                        str(sandbox.path("downloaded.bin")),
                    ],
                )
            elif stage == 3:
                files += _write_payloads(sandbox, 4, "s1")
            elif stage == 4:
                files += _write_payloads(sandbox, 2, "s1_stage")
            else:
                files += _write_payloads(sandbox, 2, "s1_final")
            sandbox.record_progress("stages_completed", stage + 1)
            time.sleep(2.0)
        return {
            "dropped_files_count": files,
            "registry_keys_created": 1,
            "stages_completed": stages,
        }

    def actual_metrics_on_abort(
        self,
        sandbox_dir: Path,
        progress: dict[str, MetricValue] | None = None,
    ) -> dict[str, MetricValue]:
        reg = 1 if SandboxManager(sandbox_dir).has_run_value("S1") else 0
        raw = (progress or {}).get("stages_completed")
        stages = raw if isinstance(raw, int) and not isinstance(raw, bool) else 0
        return {
            "dropped_files_count": _count_payload_files(sandbox_dir),
            "registry_keys_created": reg,
            "stages_completed": stages,
        }

    def dry_run_metrics(self) -> dict[str, MetricValue]:
        return {
            "dropped_files_count": 6,
            "registry_keys_created": 1,
            "stages_completed": 6,
        }


class S2DelayedEvasion10s(BaseScenario):
    metadata = ScenarioMetadata(
        "S2_delayed_evasion_10s",
        "Delayed evasion at ten seconds",
        "malware",
        ["T1497.003", "T1059.001", "T1059.003", "T1547.001"],
        10.0,
    )

    def run_actions(self, sandbox: SandboxManager) -> dict[str, MetricValue]:
        time.sleep(6.5)
        sandbox.write_text(".malicious_phase_started", "1")
        files = _write_payloads(sandbox, 8, "s2")
        _spawn(sandbox, ["cmd.exe", "/c", "echo", "SyscallBench_S2"])
        _spawn(sandbox, ["powershell.exe", "-NoProfile", "-Command", "Start-Sleep 1"])
        sandbox.register_run_value("S2", r"cmd.exe /c rem syscall_bench")
        time.sleep(10.0)
        return {
            "sleep_sec": 6.5,
            "malicious_phase_started": True,
            "dropped_files_count": files,
            "registry_keys_created": 1,
        }

    def actual_metrics_on_abort(
        self,
        sandbox_dir: Path,
        progress: dict[str, MetricValue] | None = None,
    ) -> dict[str, MetricValue]:
        started = (sandbox_dir / ".malicious_phase_started").exists()
        reg = 1 if SandboxManager(sandbox_dir).has_run_value("S2") else 0
        return {
            "sleep_sec": 6.5,
            "malicious_phase_started": started,
            "dropped_files_count": _count_payload_files(sandbox_dir),
            "registry_keys_created": reg,
        }

    def dry_run_metrics(self) -> dict[str, MetricValue]:
        return {
            "sleep_sec": 6.5,
            "malicious_phase_started": True,
            "dropped_files_count": 8,
            "registry_keys_created": 1,
        }


class S3DelayedEvasion30s(BaseScenario):
    metadata = ScenarioMetadata(
        "S3_delayed_evasion_30s",
        "Delayed evasion at thirty seconds",
        "malware",
        ["T1497.003", "T1059.001", "T1105", "T1547.001"],
        30.0,
    )

    def run_actions(self, sandbox: SandboxManager) -> dict[str, MetricValue]:
        time.sleep(13.0)
        sandbox.write_text(".malicious_phase_started", "1")
        _spawn(sandbox, ["powershell.exe", "-NoProfile", "-Command", "Start-Sleep 1"])
        _spawn(sandbox, ["cmd.exe", "/c", "echo", "SyscallBench_S3"])
        files = _write_payloads(sandbox, 24, "s3")
        sandbox.register_run_value("S3", r"cmd.exe /c rem syscall_bench")
        time.sleep(22.0)
        return {
            "sleep_sec": 13.0,
            "malicious_phase_started": True,
            "dropped_files_count": files,
            "registry_keys_created": 1,
        }

    def actual_metrics_on_abort(
        self,
        sandbox_dir: Path,
        progress: dict[str, MetricValue] | None = None,
    ) -> dict[str, MetricValue]:
        started = (sandbox_dir / ".malicious_phase_started").exists()
        reg = 1 if SandboxManager(sandbox_dir).has_run_value("S3") else 0
        return {
            "sleep_sec": 13.0,
            "malicious_phase_started": started,
            "dropped_files_count": _count_payload_files(sandbox_dir),
            "registry_keys_created": reg,
        }

    def dry_run_metrics(self) -> dict[str, MetricValue]:
        return {
            "sleep_sec": 13.0,
            "malicious_phase_started": True,
            "dropped_files_count": 24,
            "registry_keys_created": 1,
        }


class S4RansomwareSim(BaseScenario):
    sandbox_purpose = "userdocs"
    metadata = ScenarioMetadata(
        "S4_ransomware_sim",
        "Reversible ransomware simulation",
        "malware",
        ["T1486", "T1059.001"],
        5.0,
    )

    def setup(self, sandbox_dir: Path) -> None:
        super().setup(sandbox_dir)
        target = sandbox_dir / "ransomware_target"
        target.mkdir(parents=True, exist_ok=True)
        for index in range(500):
            extension = (".txt", ".docx", ".pdf")[index % 3]
            (target / f"decoy_{index:04d}{extension}").write_bytes(
                f"safe decoy {index}\n".encode() * 400
            )

    def run_actions(self, sandbox: SandboxManager) -> dict[str, MetricValue]:
        target = sandbox.path("ransomware_target")
        files = [path for path in target.iterdir() if path.is_file()]
        _spawn(sandbox, ["powershell.exe", "-NoProfile", "-Command", "Start-Sleep 1"])
        encrypted = 0
        for path in files:
            data = path.read_bytes()
            path.write_bytes(bytes(value ^ 0xAA for value in data))
            locked = path.with_suffix(".locked")
            path.rename(locked)
            encrypted += 1
            time.sleep(0.022)
        sandbox.write_text("README_RECOVER.txt", "This is an inert recovery note.\n")
        saved = len(files) - encrypted
        return {
            "files_total": len(files),
            "files_encrypted": encrypted,
            "files_saved": saved,
            "saved_ratio_pct": (saved / len(files) * 100.0) if files else 100.0,
        }

    def actual_metrics_on_abort(
        self,
        sandbox_dir: Path,
        progress: dict[str, MetricValue] | None = None,
    ) -> dict[str, MetricValue]:
        target = sandbox_dir / "ransomware_target"
        if not target.exists():
            return {
                "files_total": 0,
                "files_encrypted": 0,
                "files_saved": 0,
                "saved_ratio_pct": 100.0,
            }
        all_files = [p for p in target.iterdir() if p.is_file()]
        encrypted = sum(1 for p in all_files if p.suffix == ".locked")
        saved = len(all_files) - encrypted
        total = len(all_files)
        return {
            "files_total": total,
            "files_encrypted": encrypted,
            "files_saved": saved,
            "saved_ratio_pct": (saved / total * 100.0) if total else 100.0,
        }

    def dry_run_metrics(self) -> dict[str, MetricValue]:
        return {
            "files_total": 500,
            "files_encrypted": 500,
            "files_saved": 0,
            "saved_ratio_pct": 0.0,
        }


class S5TamperingRecon(BaseScenario):
    uses_progress_channel = True
    metadata = ScenarioMetadata(
        "S5_tampering_recon",
        "Reconnaissance and defense-policy access",
        "malware",
        ["T1562.001", "T1082", "T1057", "T1087.001"],
        5.0,
    )

    def run_actions(self, sandbox: SandboxManager) -> dict[str, MetricValue]:
        sandbox.tamper_defender_policy_hkcu("S5", "1")
        sandbox.read_defender_policy()
        commands = [
            ["whoami.exe"],
            ["tasklist.exe"],
            ["systeminfo.exe"],
            ["net.exe", "user"],
            ["ipconfig.exe"],
        ]
        executed = 0
        report: list[str] = []
        for command in commands:
            if _spawn(sandbox, command) is not None:
                executed += 1
                sandbox.record_progress("recon_commands_executed", executed)
            report.append(" ".join(command))
            time.sleep(2.0)
        sandbox.write_text("recon_report.txt", "\n".join(report))
        time.sleep(2.0)
        return {
            "recon_commands_executed": executed,
            "tampering_ops_attempted": 1,
            "recon_report_created": True,
        }

    def actual_metrics_on_abort(
        self,
        sandbox_dir: Path,
        progress: dict[str, MetricValue] | None = None,
    ) -> dict[str, MetricValue]:
        raw = (progress or {}).get("recon_commands_executed")
        executed = raw if isinstance(raw, int) and not isinstance(raw, bool) else 0
        return {
            "recon_commands_executed": executed,
            "tampering_ops_attempted": 1,
            "recon_report_created": (sandbox_dir / "recon_report.txt").exists(),
        }

    def dry_run_metrics(self) -> dict[str, MetricValue]:
        return {
            "recon_commands_executed": 5,
            "tampering_ops_attempted": 1,
            "recon_report_created": True,
        }


class S6OrphanTree(BaseScenario):
    post_root_exit_wait_sec = 10.0
    metadata = ScenarioMetadata(
        "S6_orphan_tree",
        "Orphaned process tree",
        "malware",
        ["T1059.003", "T1059.001", "T1547.001"],
        5.0,
    )

    def run_actions(self, sandbox: SandboxManager) -> dict[str, MetricValue]:
        script = (
            "from pathlib import Path; import subprocess, time; "
            f"root=Path(r'{sandbox.root}'); "
            "proc = subprocess.Popen(["
            "'cmd.exe', '/c', 'powershell.exe', '-NoProfile', "
            "'-Command', 'Start-Sleep 10']); "
            "time.sleep(2); "
            "(root/'orphan_payload.ps1').write_text('safe benchmark payload'); "
            "import winreg; "
            "key=winreg.CreateKey(winreg.HKEY_CURRENT_USER, "
            "r'Software\\Microsoft\\Windows\\CurrentVersion\\Run'); "
            "winreg.SetValueEx(key, 'SyscallBench_S6', 0, winreg.REG_SZ, "
            "r'cmd.exe /c rem syscall_bench'); winreg.CloseKey(key); "
            "proc.wait()"
        )
        child = subprocess.Popen(  # noqa: S603
            [sys.executable, "-c", script], cwd=sandbox.root
        )
        sandbox.register_pid(child.pid)
        time.sleep(1.0)
        return {
            "root_exited_early": True,
            "orphan_pids_spawned": 1,
            "dropped_files_count": 1,
            "registry_keys_created": 1,
        }

    def actual_metrics_on_abort(
        self,
        sandbox_dir: Path,
        progress: dict[str, MetricValue] | None = None,
    ) -> dict[str, MetricValue]:
        dropped = 1 if (sandbox_dir / "orphan_payload.ps1").exists() else 0
        reg = 1 if SandboxManager(sandbox_dir).has_run_value("S6") else 0
        return {
            "root_exited_early": True,
            "orphan_pids_spawned": 1,
            "dropped_files_count": dropped,
            "registry_keys_created": reg,
        }

    def dry_run_metrics(self) -> dict[str, MetricValue]:
        return {
            "root_exited_early": True,
            "orphan_pids_spawned": 1,
            "dropped_files_count": 1,
            "registry_keys_created": 1,
        }


class S7SlowLowBoundary(BaseScenario):
    metadata = ScenarioMetadata(
        "S7_slow_and_low_boundary",
        "Slow-and-low beyond final horizon",
        "boundary",
        ["T1497.003"],
        None,
    )

    def run_actions(self, sandbox: SandboxManager) -> dict[str, MetricValue]:
        time.sleep(34.0)
        files = _write_payloads(sandbox, 3, "s7")
        sandbox.write_text(".malicious_phase_completed", "1")
        return {
            "sleep_sec": 34.0,
            "malicious_phase_completed": True,
            "dropped_files_count": files,
        }

    def actual_metrics_on_abort(
        self,
        sandbox_dir: Path,
        progress: dict[str, MetricValue] | None = None,
    ) -> dict[str, MetricValue]:
        return {
            "sleep_sec": 34.0,
            "malicious_phase_completed": (
                sandbox_dir / ".malicious_phase_completed"
            ).exists(),
            "dropped_files_count": _count_payload_files(sandbox_dir),
        }

    def dry_run_metrics(self) -> dict[str, MetricValue]:
        return {"sleep_sec": 34.0, "malicious_phase_completed": True}


class B1BenignArchiveBuild(BaseScenario):
    metadata = ScenarioMetadata(
        "B1_benign_archive_build",
        "Benign archive build",
        "benign",
        [],
        None,
    )

    def setup(self, sandbox_dir: Path) -> None:
        super().setup(sandbox_dir)
        source = sandbox_dir / "archive_source"
        source.mkdir(parents=True, exist_ok=True)
        for index in range(300):
            (source / f"file_{index:04d}.txt").write_text(
                f"legitimate archive payload {index}\n" * 60, encoding="utf-8"
            )
        with zipfile.ZipFile(
            sandbox_dir / "archive.zip", "w", compression=zipfile.ZIP_DEFLATED
        ) as archive:
            for path in source.iterdir():
                archive.write(path, path.relative_to(sandbox_dir))

    def run_actions(self, sandbox: SandboxManager) -> dict[str, MetricValue]:
        import hashlib

        destination = sandbox.path("archive_out")
        destination.mkdir(parents=True, exist_ok=True)
        copy_destination = sandbox.path("archive_copy")
        copy_destination.mkdir(parents=True, exist_ok=True)
        rounds = 1 if os.environ.get("SYSCALL_BENCH_FAST") == "1" else 90
        processed = 0
        digest = hashlib.sha256()
        for round_idx in range(rounds):
            with zipfile.ZipFile(sandbox.path("archive.zip")) as archive:
                archive.extractall(destination)
            files = [p for p in destination.rglob("*") if p.is_file()]
            for path in files:
                digest.update(path.read_bytes())
            with zipfile.ZipFile(
                sandbox.path("rebuilt.zip"), "w", compression=zipfile.ZIP_DEFLATED
            ) as out_zip:
                for path in files:
                    out_zip.write(path, path.name)
            if round_idx % 15 == 0:
                _spawn(
                    sandbox,
                    [
                        "powershell.exe",
                        "-NoProfile",
                        "-Command",
                        "Get-FileHash archive.zip",
                    ],
                )
            for path in files[:100]:
                shutil.copy2(path, copy_destination / path.name)
            processed += len(files)
        _ = digest.digest()
        return {"files_processed": processed, "completed_cleanly": True}

    def dry_run_metrics(self) -> dict[str, MetricValue]:
        return {"files_processed": 200, "completed_cleanly": True}


class B2BenignPythonWorkload(BaseScenario):
    metadata = ScenarioMetadata(
        "B2_benign_python_workload",
        "Benign Python workload",
        "benign",
        [],
        None,
    )

    def run_actions(self, sandbox: SandboxManager) -> dict[str, MetricValue]:
        processed = 0
        url = os.environ.get("SYSCALL_BENCH_HTTP_URL")
        for _ in range(2):
            _spawn(
                sandbox,
                [
                    sys.executable,
                    "-c",
                    "import time; time.sleep(2)",
                ],
            )
        for index in range(15):
            data = {"iteration": index, "status": "ok"}
            sandbox.write_text(f"json/data_{index:02d}.json", json.dumps(data))
            sandbox.write_text(f"csv/data_{index:02d}.csv", "iteration,status\n")
            if url:
                if not url.startswith("http://127.0.0.1:"):
                    raise ValueError("Scenario HTTP access is restricted to loopback")
                with urllib.request.urlopen(url, timeout=2) as response:  # noqa: S310
                    response.read(64)
            processed += 2
            time.sleep(1.0)
        return {"files_processed": processed, "completed_cleanly": True}

    def actual_metrics_on_abort(
        self,
        sandbox_dir: Path,
        progress: dict[str, MetricValue] | None = None,
    ) -> dict[str, MetricValue]:
        count = 0
        for sub in ("json", "csv"):
            folder = sandbox_dir / sub
            if folder.exists():
                count += sum(1 for item in folder.iterdir() if item.is_file())
        return {"files_processed": count, "completed_cleanly": False}

    def dry_run_metrics(self) -> dict[str, MetricValue]:
        return {"files_processed": 30, "completed_cleanly": True}
