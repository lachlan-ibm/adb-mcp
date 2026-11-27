"""Runtime configuration from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from .errors import AdbError

TOOLSETS = ("core", "ui", "apps", "settings", "firmware", "images", "flash")


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    return raw in {"1", "true", "yes", "on"}


@dataclass
class Config:
    adb_path: str | None = None
    fastboot_path: str | None = None
    workdir: Path = field(default_factory=lambda: Path.home() / "adb-mcp")
    extra_roots: list[Path] = field(default_factory=list)
    allow_flash: bool = False
    allow_shell: bool = True
    job_wait_seconds: float = 40.0
    max_output_chars: int = 30_000
    toolsets: tuple[str, ...] = TOOLSETS

    @classmethod
    def from_env(cls) -> Config:
        workdir = Path(os.environ.get("ADB_MCP_WORKDIR") or Path.home() / "adb-mcp").expanduser()
        extra = [
            Path(p).expanduser()
            for p in os.environ.get("ADB_MCP_ALLOWED_PATHS", "").split(os.pathsep)
            if p.strip()
        ]
        toolsets = tuple(
            t.strip() for t in os.environ.get("ADB_MCP_TOOLSETS", ",".join(TOOLSETS)).split(",") if t.strip()
        )
        unknown = set(toolsets) - set(TOOLSETS)
        if unknown:
            raise SystemExit(f"ADB_MCP_TOOLSETS has unknown entries {sorted(unknown)}; valid: {', '.join(TOOLSETS)}")
        return cls(
            adb_path=os.environ.get("ADB_MCP_ADB") or None,
            fastboot_path=os.environ.get("ADB_MCP_FASTBOOT") or None,
            workdir=workdir,
            extra_roots=extra,
            allow_flash=_bool("ADB_MCP_ALLOW_FLASH", False),
            allow_shell=_bool("ADB_MCP_ALLOW_SHELL", True),
            job_wait_seconds=float(os.environ.get("ADB_MCP_JOB_WAIT", "40")),
            max_output_chars=int(os.environ.get("ADB_MCP_MAX_OUTPUT", "30000")),
            toolsets=("core", *[t for t in toolsets if t != "core"]),
        )

    @property
    def roots(self) -> list[Path]:
        return [self.workdir.resolve(), *(r.resolve() for r in self.extra_roots)]

    def local_path(self, path: str | None, default: str | Path, *, must_exist: bool = False) -> Path:
        """Resolve a host path for reading or writing.

        Relative paths land in the workspace. The resolved path (symlinks followed) must be inside the
        workspace or one of ADB_MCP_ALLOWED_PATHS, so device content or a confused agent cannot make
        the server touch arbitrary files on the host.
        """
        candidate = Path(path).expanduser() if path else Path(default)
        if not candidate.is_absolute():
            candidate = self.workdir / candidate
        resolved = candidate.resolve()
        if not any(resolved == root or resolved.is_relative_to(root) for root in self.roots):
            allowed = ", ".join(str(r) for r in self.roots)
            raise AdbError(
                f"Host path {resolved} is outside the allowed roots ({allowed}). Use a path inside the "
                f"workspace, or ask the user to add the directory to ADB_MCP_ALLOWED_PATHS."
            )
        if must_exist and not resolved.exists():
            raise AdbError(f"Host path not found: {resolved}")
        return resolved
