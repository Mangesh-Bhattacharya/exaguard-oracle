"""Evidence collection.

Three sources, one interface:

* ``live``   - run the real commands / read the real files on this host
* ``bundle`` - read a directory of captured outputs (``<key>.txt``), which is
               how you assess an Exadata rack from a Mac or Windows laptop
* ``demo``   - use the bundled synthetic fixtures, so the whole pipeline can be
               exercised anywhere with no Oracle software installed

A check never cares which one it got.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, Optional

from .model import Evidence
from .platform_info import WINDOWS, CommandResult, HostProfile, run

MAX_EVIDENCE_CHARS = 8000

# key -> (argv, description). argv=None means "read a file instead".
COMMAND_PLAN: Dict[str, tuple] = {
    "imageinfo":      (["imageinfo"], "Exadata image / software version"),
    "cell_detail":    (["cellcli", "-e", "list", "cell", "detail"], "Storage cell configuration"),
    "cell_users":     (["cellcli", "-e", "list", "cellusers", "detail"], "Storage cell local users"),
    "cell_roles":     (["cellcli", "-e", "list", "role", "detail"], "Storage cell RBAC roles"),
    "cell_griddisk":  (["cellcli", "-e", "list", "griddisk", "attributes", "name,asmmodestatus,status"], "Grid disks"),
    "cell_keys":      (["cellcli", "-e", "list", "key", "detail"], "Cell security keys (ASM-scoped security)"),
    "dbserver_detail": (["dbmcli", "-e", "list", "dbserver", "detail"], "Compute node configuration"),
    "ibstat":         (["ibstat"], "InfiniBand / RoCE fabric status"),
    "crs_status":     (["crsctl", "check", "crs"], "Grid Infrastructure status"),
    "ip_link":        (["ip", "-o", "link"], "Network interfaces"),
    "selinux":        (["getenforce"], "SELinux enforcing mode"),
    "firewalld":      (["firewall-cmd", "--state"], "Host firewall state"),
    "iptables":       (["iptables", "-S"], "Packet filter rules"),
    "auditctl":       (["auditctl", "-s"], "Linux audit subsystem status"),
    "rpm_openssl":    (["openssl", "version"], "OpenSSL version"),
    "listening":      (["ss", "-tulnp"], "Listening sockets"),
    "chrony":         (["chronyc", "tracking"], "Time synchronisation"),
    "ilom_users":     (["ipmitool", "user", "list", "1"], "ILOM / service processor accounts"),
}

FILE_PLAN: Dict[str, tuple] = {
    "sshd_config":    ("/etc/ssh/sshd_config", "SSH daemon configuration"),
    "passwd":         ("/etc/passwd", "Local accounts"),
    "login_defs":     ("/etc/login.defs", "Password ageing policy"),
    "pwquality":      ("/etc/security/pwquality.conf", "Password complexity policy"),
    "sysctl":         ("/etc/sysctl.conf", "Kernel network parameters"),
    "listener_ora":   ("$TNS_ADMIN/listener.ora", "Database listener configuration"),
    "sqlnet_ora":     ("$TNS_ADMIN/sqlnet.ora", "Oracle Net encryption settings"),
    "init_params":    ("$ORACLE_HOME/dbs/initparams.ora", "Database instance parameters"),
    "cellinit":       ("/opt/oracle/cell/cellsrv/deploy/config/cellinit.ora", "Cell initialisation"),
    "exadata_conf":   ("/opt/oracle.cellos/cell.conf", "Exadata OS configuration"),
}

ALL_KEYS = sorted(set(COMMAND_PLAN) | set(FILE_PLAN))


def _truncate(text: str) -> tuple:
    if len(text) <= MAX_EVIDENCE_CHARS:
        return text, False
    return text[:MAX_EVIDENCE_CHARS] + "\n...[truncated]", True


def _expand(path: str) -> str:
    """Expand $ORACLE_HOME / $TNS_ADMIN, falling back to conventional paths."""
    if "$TNS_ADMIN" in path:
        base = os.environ.get("TNS_ADMIN")
        if not base:
            oh = os.environ.get("ORACLE_HOME", "")
            base = os.path.join(oh, "network", "admin") if oh else ""
        path = path.replace("$TNS_ADMIN", base)
    if "$ORACLE_HOME" in path:
        path = path.replace("$ORACLE_HOME", os.environ.get("ORACLE_HOME", ""))
    return os.path.expanduser(path)


class Collector:
    """Lazily gathers evidence and caches it for the duration of a run."""

    def __init__(self, mode: str = "live", bundle_dir: Optional[str] = None,
                 host: Optional[HostProfile] = None, timeout: int = 30):
        if mode not in ("live", "bundle", "demo"):
            raise ValueError(f"unknown collection mode: {mode}")
        self.mode = mode
        self.timeout = timeout
        self.host = host
        self.bundle_dir = Path(bundle_dir) if bundle_dir else None
        if mode == "demo":
            self.bundle_dir = Path(__file__).resolve().parent.parent / "data" / "demo"
        if mode in ("bundle", "demo"):
            if not self.bundle_dir or not self.bundle_dir.is_dir():
                raise FileNotFoundError(f"evidence bundle not found: {self.bundle_dir}")
        self._cache: Dict[str, Evidence] = {}
        self.notes: list = []

    # ------------------------------------------------------------------
    def available(self, key: str) -> bool:
        ev = self.get(key)
        return ev is not None and bool(ev.content.strip())

    def get(self, key: str) -> Optional[Evidence]:
        if key in self._cache:
            return self._cache[key]
        ev = self._collect(key)
        if ev is not None:
            self._cache[key] = ev
        return ev

    def text(self, key: str) -> str:
        ev = self.get(key)
        return ev.content if ev else ""

    # ------------------------------------------------------------------
    def _collect(self, key: str) -> Optional[Evidence]:
        if self.mode in ("bundle", "demo"):
            return self._from_bundle(key)
        if key in COMMAND_PLAN:
            return self._from_command(key)
        if key in FILE_PLAN:
            return self._from_file(key)
        return None

    def _from_bundle(self, key: str) -> Optional[Evidence]:
        # Evidence keys are plain names, never paths. Reject separators so a
        # crafted key cannot traverse out of the bundle directory.
        if not key or "/" in key or "\\" in key or key in (".", ".."):
            return Evidence(source=f"bundle:{key}", content="",
                            note="invalid evidence key")
        bundle_root = self.bundle_dir.resolve()
        for name in (f"{key}.txt", f"{key}.out", f"{key}.log", key):
            candidate = self.bundle_dir / name
            # A symlink inside an untrusted bundle must not pull in files
            # from outside it; only read resolved paths still contained.
            try:
                resolved = candidate.resolve()
            except OSError:
                continue
            if resolved.parent != bundle_root:
                continue
            if candidate.is_file():
                try:
                    raw = candidate.read_text(encoding="utf-8", errors="replace")
                except OSError as exc:
                    return Evidence(source=str(candidate), note=f"unreadable: {exc}")
                content, trunc = _truncate(raw)
                return Evidence(source=f"bundle:{name}", content=content, truncated=trunc)
        return Evidence(source=f"bundle:{key}", content="", note="not present in bundle")

    def _from_command(self, key: str) -> Evidence:
        argv, desc = COMMAND_PLAN[key]
        result: CommandResult = run(argv, timeout=self.timeout)
        if not result.available:
            return Evidence(source=" ".join(argv), content="", note="command not installed")
        body = result.stdout if result.stdout.strip() else result.stderr
        content, trunc = _truncate(body)
        note = "" if result.ok else f"exit={result.returncode}"
        return Evidence(source=" ".join(argv), content=content, truncated=trunc, note=note)

    def _from_file(self, key: str) -> Evidence:
        raw_path, desc = FILE_PLAN[key]
        path = _expand(raw_path)
        if not path or (WINDOWS and path.startswith("/")):
            return Evidence(source=raw_path, content="", note="path not applicable on this OS")
        p = Path(path)
        if not p.is_file():
            return Evidence(source=path, content="", note="file not present")
        try:
            raw = p.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return Evidence(source=path, content="", note=f"unreadable: {exc}")
        content, trunc = _truncate(raw)
        return Evidence(source=path, content=content, truncated=trunc)

    # ------------------------------------------------------------------
    def export(self, dest: str) -> int:
        """Write everything collected so far to a bundle directory.

        This is how you capture a rack once and then analyse it repeatedly,
        or hand the evidence to someone else without rack access.
        """
        out = Path(dest)
        out.mkdir(parents=True, exist_ok=True)
        written = 0
        for key in ALL_KEYS:
            ev = self.get(key)
            if ev is None or not ev.content.strip():
                continue
            (out / f"{key}.txt").write_text(ev.content, encoding="utf-8")
            written += 1
        return written
