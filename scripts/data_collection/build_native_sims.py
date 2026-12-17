"""Build all 6 native C# simulators for clean dataset collection."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

PROJECTS = (
    "SimCryptNative",
    "SimDropperNative",
    "SimStealerNative",
    "SimTamperNative",
    "BenignBackupTool",
    "BenignReportIndexer",
)


def build_all(configuration: str = "Release") -> dict[str, Path]:
    """Build all native_sims C# projects via dotnet build and return exe paths."""
    dotnet = shutil.which("dotnet")
    if dotnet is None:
        raise RuntimeError(
            "dotnet SDK not found in PATH. Install .NET 8 SDK to build native sims."
        )

    base_dir = Path(__file__).resolve().parent / "native_sims"
    built: dict[str, Path] = {}
    for name in PROJECTS:
        csproj = base_dir / name / f"{name}.csproj"
        if not csproj.exists():
            raise FileNotFoundError(f"Missing C# project: {csproj}")
        subprocess.run(  # noqa: S603
            [dotnet, "build", str(csproj), "-c", configuration],
            check=True,
        )
        exe_name = f"{name}.exe" if sys.platform == "win32" else name
        exe_path = base_dir / name / "bin" / configuration / "net8.0" / exe_name
        built[name] = exe_path
        print(f"[OK] {name} -> {exe_path}")
    return built


def main() -> int:
    build_all()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
