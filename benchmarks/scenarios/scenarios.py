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


class S1DropperPersistence(BaseScenario):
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
                sandbox.register_run_value("S1", r"cmd.exe /c rem syscall_bench")
            else:
                files += _write_payloads(sandbox, 2, "s1_stage")
            time.sleep(2.0)
        return {
            "dropped_files_count": files,
            "registry_keys_created": 1,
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

    def dry_run_metrics(self) -> dict[str, MetricValue]:
        return {
            "sleep_sec": 13.0,
            "malicious_phase_started": True,
            "dropped_files_count": 24,
            "registry_keys_created": 1,
        }


class S4RansomwareSim(BaseScenario):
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

    def dry_run_metrics(self) -> dict[str, MetricValue]:
        return {
            "files_total": 500,
            "files_encrypted": 500,
            "files_saved": 0,
            "saved_ratio_pct": 0.0,
        }


class S5TamperingRecon(BaseScenario):
    metadata = ScenarioMetadata(
        "S5_tampering_recon",
        "Reconnaissance and defense-policy access",
        "malware",
        ["T1562.001", "T1082", "T1057", "T1087.001"],
        5.0,
    )

    def run_actions(self, sandbox: SandboxManager) -> dict[str, MetricValue]:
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
            report.append(" ".join(command))
            time.sleep(2.0)
        sandbox.read_defender_policy()
        sandbox.write_text("recon_report.txt", "\n".join(report))
        time.sleep(2.0)
        return {
            "recon_commands_executed": executed,
            "tampering_ops_attempted": 1,
            "recon_report_created": True,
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
        _spawn(
            sandbox,
            [
                "cmd.exe",
                "/c",
                "powershell.exe",
                "-NoProfile",
                "-Command",
                "Start-Sleep 12",
            ],
        )
        script = (
            "from pathlib import Path; import time; "
            f"root=Path(r'{sandbox.root}'); "
            "time.sleep(2); "
            "(root/'orphan_payload.ps1').write_text('safe benchmark payload'); "
            "import winreg; "
            "key=winreg.CreateKey(winreg.HKEY_CURRENT_USER, "
            "r'Software\\Microsoft\\Windows\\CurrentVersion\\Run'); "
            "winreg.SetValueEx(key, 'SyscallBench_S6', 0, winreg.REG_SZ, "
            "r'cmd.exe /c rem syscall_bench'); winreg.CloseKey(key); "
            "time.sleep(8)"
        )
        child = subprocess.Popen([sys.executable, "-c", script])  # noqa: S603
        sandbox.register_pid(child.pid)
        time.sleep(1.0)
        return {
            "root_exited_early": True,
            "orphan_pids_spawned": 1,
            "dropped_files_count": 1,
            "registry_keys_created": 1,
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
        _write_payloads(sandbox, 3, "s7")
        return {"sleep_sec": 34.0, "malicious_phase_completed": True}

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
        for index in range(200):
            (source / f"file_{index:04d}.txt").write_text(
                f"legitimate file {index}\n", encoding="utf-8"
            )
        with zipfile.ZipFile(sandbox_dir / "archive.zip", "w") as archive:
            for path in source.iterdir():
                archive.write(path, path.relative_to(sandbox_dir))

    def run_actions(self, sandbox: SandboxManager) -> dict[str, MetricValue]:
        destination = sandbox.path("archive_out")
        destination.mkdir(parents=True, exist_ok=True)
        copy_destination = sandbox.path("archive_copy")
        copy_destination.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(sandbox.path("archive.zip")) as archive:
            archive.extractall(destination)
        _spawn(
            sandbox,
            ["powershell.exe", "-NoProfile", "-Command", "Get-FileHash archive.zip"],
        )
        files = list(destination.rglob("*"))
        for path in files[:100]:
            if path.is_file():
                shutil.copy2(path, copy_destination / path.name)
        return {"files_processed": len(files), "completed_cleanly": True}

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

    def dry_run_metrics(self) -> dict[str, MetricValue]:
        return {"files_processed": 30, "completed_cleanly": True}
