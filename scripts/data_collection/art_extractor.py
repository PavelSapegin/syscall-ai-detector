"""Extract clean Atomic Red Team commands from local YAML without Invoke-AtomicTest."""

from __future__ import annotations

import logging
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

logger = logging.getLogger("data_collection.art")

_ARG_PATTERN = re.compile(r"#\{([^}]+)\}")
_URL_PATTERN = re.compile(r"https?://[^\s\"'<>`]+")


@dataclass(frozen=True)
class AtomicTestSpec:
    """Extracted single Atomic Red Team test ready for standalone execution."""

    tech: str
    test_number: int
    name: str
    executor: str
    command: str
    cleanup_command: str
    elevation_required: bool


def find_atomics_dir(explicit: Path | None = None) -> Path | None:
    """Locate local Atomic Red Team atomics/ directory."""
    if explicit is not None:
        return explicit if explicit.exists() else None

    default = Path(r"C:\AtomicRedTeam\atomics")
    if default.exists():
        return default

    if os.name == "nt":
        try:
            res = subprocess.run(
                [  # noqa: S607
                    "powershell.exe",
                    "-NoProfile",
                    "-Command",
                    "(Get-Module -ListAvailable invoke-atomicredteam | "
                    "Select-Object -First 1).ModuleBase",
                ],
                capture_output=True,
                text=True,
                timeout=10.0,
                check=False,
            )
            mod_base = res.stdout.strip()
            if mod_base:
                candidate = Path(mod_base).parent / "atomics"
                if candidate.exists():
                    return candidate
                candidate2 = Path(mod_base) / "atomics"
                if candidate2.exists():
                    return candidate2
        except (OSError, subprocess.SubprocessError):
            pass
    return None


def _substitute_args(
    template: str,
    input_arguments: dict[str, Any],
    local_http_base: str | None = None,
) -> str:
    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        arg_def = input_arguments.get(key)
        if isinstance(arg_def, dict):
            val = str(arg_def.get("default", ""))
        elif arg_def is not None:
            val = str(arg_def)
        else:
            val = ""
        return val

    resolved = _ARG_PATTERN.sub(_replace, template)
    if local_http_base:
        base = local_http_base.rstrip("/")
        resolved = _URL_PATTERN.sub(lambda m: f"{base}/payload.bin", resolved)
    return resolved


def load_atomic_test(
    atomics_dir: Path,
    tech: str,
    test_number: int,
    local_http_base: str | None = None,
) -> AtomicTestSpec | None:
    """Load the `test_number`-th (1-based) Windows atomic test for `tech`."""
    if yaml is None:
        logger.warning("PyYAML is not installed; cannot parse %s", tech)
        return None

    yaml_path = atomics_dir / tech / f"{tech}.yaml"
    if not yaml_path.exists():
        logger.warning("Atomic YAML not found: %s", yaml_path)
        return None

    try:
        doc = yaml.safe_load(yaml_path.read_text(encoding="utf-8", errors="replace"))
    except Exception as exc:
        logger.warning("Failed to parse %s: %s", yaml_path, exc)
        return None

    if not isinstance(doc, dict):
        return None
    tests = doc.get("atomic_tests")
    if not isinstance(tests, list):
        return None

    win_tests = [
        t
        for t in tests
        if isinstance(t, dict)
        and "windows" in [str(p).lower() for p in (t.get("supported_platforms") or [])]
    ]
    if test_number < 1 or test_number > len(win_tests):
        logger.warning(
            "Atomic test %s #%d out of range (found %d Windows tests)",
            tech,
            test_number,
            len(win_tests),
        )
        return None

    test = win_tests[test_number - 1]
    executor_obj = test.get("executor") or {}
    if not isinstance(executor_obj, dict):
        return None
    executor_name = str(executor_obj.get("name") or "").lower()
    raw_cmd = str(executor_obj.get("command") or "").strip()
    if not raw_cmd or executor_name == "manual":
        logger.warning("Atomic test %s #%d has no automated command", tech, test_number)
        return None

    raw_cleanup = str(executor_obj.get("cleanup_command") or "").strip()
    input_args = test.get("input_arguments") or {}
    if not isinstance(input_args, dict):
        input_args = {}

    command = _substitute_args(raw_cmd, input_args, local_http_base=local_http_base)
    cleanup = _substitute_args(raw_cleanup, input_args, local_http_base=None)

    return AtomicTestSpec(
        tech=tech,
        test_number=test_number,
        name=str(test.get("name") or f"{tech}_{test_number}"),
        executor=executor_name,
        command=command,
        cleanup_command=cleanup,
        elevation_required=bool(executor_obj.get("elevation_required", False)),
    )
