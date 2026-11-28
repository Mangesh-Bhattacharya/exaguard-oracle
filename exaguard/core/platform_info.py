"""Platform detection and portable command execution.

Nothing in here assumes a POSIX shell, so the same code paths work on
Windows, macOS and Linux. Commands are always executed as argument
vectors (never through a shell) to avoid quoting differences between
cmd.exe, PowerShell and sh.
"""
from __future__ import annotations

import os
import platform
import shutil
import socket
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from typing import Optional, Sequence

WINDOWS = sys.platform.startswith("win")
MACOS = sys.platform == "darwin"
LINUX = sys.platform.startswith("linux")

# Binaries that only exist on a real Exadata machine (or an Oracle DB host).
EXADATA_BINARIES = ("cellcli", "dbmcli", "dcli", "exadcli", "imageinfo", "ibstat")
ORACLE_BINARIES = ("sqlplus", "crsctl", "srvctl", "asmcmd", "orabase")


@dataclass
class CommandResult:
    """Outcome of one external command."""

    argv: list = field(default_factory=list)
    returncode: int = -1
    stdout: str = ""
    stderr: str = ""
    available: bool = True
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.available and not self.timed_out and self.returncode == 0

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class HostProfile:
    """What kind of machine are we standing on?"""

    hostname: str
    os_name: str
    os_release: str
    os_version: str
    machine: str
    python_version: str
    is_windows: bool
    is_macos: bool
    is_linux: bool
    exadata_tools: dict = field(default_factory=dict)
    oracle_tools: dict = field(default_factory=dict)

    @property
    def looks_like_exadata(self) -> bool:
        return any(self.exadata_tools.values())

    @property
    def looks_like_oracle_host(self) -> bool:
        return any(self.oracle_tools.values())

    @property
    def role(self) -> str:
        if self.exadata_tools.get("cellcli"):
            return "exadata-storage-cell"
        if self.exadata_tools.get("dbmcli"):
            return "exadata-db-node"
        if self.looks_like_oracle_host:
            return "oracle-database-host"
        return "workstation"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["role"] = self.role
        d["looks_like_exadata"] = self.looks_like_exadata
        return d


def which(name: str) -> Optional[str]:
    """shutil.which, but also probes the usual Oracle install roots."""
    found = shutil.which(name)
    if found:
        return found
    extra_roots = []
    env_home = os.environ.get("ORACLE_HOME")
    if env_home:
        extra_roots.append(os.path.join(env_home, "bin"))
    if not WINDOWS:
        extra_roots += ["/opt/oracle/cell/cellsrv/bin", "/usr/local/bin", "/opt/oracle.SupportTools"]
    for root in extra_roots:
        candidate = os.path.join(root, name + (".exe" if WINDOWS else ""))
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def run(argv: Sequence[str], timeout: int = 30, input_text: Optional[str] = None) -> CommandResult:
    """Run a command without a shell. Never raises."""
    argv = list(argv)
    exe = which(argv[0])
    if exe is None:
        return CommandResult(argv=argv, available=False, stderr=f"{argv[0]}: not found on PATH")
    argv[0] = exe
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            input=input_text,
            check=False,
        )
        return CommandResult(
            argv=argv,
            returncode=proc.returncode,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
        )
    except subprocess.TimeoutExpired:
        return CommandResult(argv=argv, timed_out=True, stderr="timed out")
    except OSError as exc:  # permission denied, bad exec format, ...
        return CommandResult(argv=argv, returncode=-1, stderr=str(exc))


def detect_host() -> HostProfile:
    uname = platform.uname()
    return HostProfile(
        hostname=socket.gethostname(),
        os_name=uname.system,
        os_release=uname.release,
        os_version=uname.version,
        machine=uname.machine,
        python_version=platform.python_version(),
        is_windows=WINDOWS,
        is_macos=MACOS,
        is_linux=LINUX,
        exadata_tools={b: bool(which(b)) for b in EXADATA_BINARIES},
        oracle_tools={b: bool(which(b)) for b in ORACLE_BINARIES},
    )
