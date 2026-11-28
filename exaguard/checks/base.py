"""Check registry and shared parsing helpers."""
from __future__ import annotations

import re
import traceback
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional

from ..core.collector import Collector
from ..core.model import Evidence, Finding, Severity, Status
from ..core.platform_info import HostProfile

REGISTRY: Dict[str, Check] = {}


@dataclass
class Check:
    id: str
    title: str
    component: str
    severity: Severity
    fn: Callable
    requires: tuple = ()        # evidence keys that must be non-empty
    references: tuple = ()
    tags: tuple = ()
    profiles: tuple = ("default",)


def check(cid: str, title: str, component: str, severity: Severity,
          requires: tuple = (), references: tuple = (), tags: tuple = (),
          profiles: tuple = ("default",)):
    """Decorator registering a control.

    The wrapped function receives ``(collector, host)`` and returns either a
    ``Finding``, a list of ``Finding``, or ``None`` to mean "not applicable".
    """
    def deco(fn: Callable) -> Callable:
        if cid in REGISTRY:
            raise ValueError(f"duplicate check id {cid}")
        REGISTRY[cid] = Check(cid, title, component, severity, fn,
                              requires, references, tags, profiles)
        return fn
    return deco


# ----------------------------------------------------------------------
# parsing helpers shared by the checks
# ----------------------------------------------------------------------

def directive(text: str, name: str, default: Optional[str] = None) -> Optional[str]:
    """Last uncommented ``name value`` from an sshd_config-style file."""
    value = default
    pattern = re.compile(rf"^\s*{re.escape(name)}\s+(.+?)\s*$", re.IGNORECASE)
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        m = pattern.match(line)
        if m:
            value = m.group(1).strip()
    return value


def kv_attribute(text: str, name: str) -> Optional[str]:
    """Value from ``cellcli``/``dbmcli`` detail output (``name:  value``)."""
    pattern = re.compile(rf"^\s*{re.escape(name)}\s*:\s*(.*?)\s*$", re.IGNORECASE)
    for line in text.splitlines():
        m = pattern.match(line)
        if m:
            return m.group(1).strip()
    return None


def ini_value(text: str, name: str) -> Optional[str]:
    """Value from a ``key = value`` config file (login.defs, sqlnet.ora, ...)."""
    pattern = re.compile(rf"^\s*{re.escape(name)}\s*[= \t]\s*(.+?)\s*$", re.IGNORECASE)
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = pattern.match(line)
        if m:
            return m.group(1).strip().strip('"').strip("'")
    return None


def truthy(value: Optional[str]) -> bool:
    return str(value).strip().lower() in ("true", "yes", "on", "1", "enabled", "enable")


def mk(check_obj: Check, status: Status, *, detected: Optional[str] = None,
       expected: Optional[str] = None, description: str = "", rationale: str = "",
       remediation: str = "", evidence: Optional[List[Evidence]] = None,
       severity: Optional[Severity] = None) -> Finding:
    """Build a Finding pre-filled from the check's metadata."""
    return Finding(
        check_id=check_obj.id,
        title=check_obj.title,
        status=status,
        severity=severity or check_obj.severity,
        component=check_obj.component,
        description=description,
        rationale=rationale,
        remediation=remediation,
        references=list(check_obj.references),
        evidence=evidence or [],
        detected_value=detected,
        expected_value=expected,
        tags=list(check_obj.tags),
    )


# ----------------------------------------------------------------------

def run_all(collector: Collector, host: HostProfile, profile: str = "default",
            only: Optional[List[str]] = None) -> tuple:
    """Execute every applicable check. Returns ``(findings, errors)``."""
    findings: List[Finding] = []
    errors: List[str] = []

    for cid, chk in sorted(REGISTRY.items()):
        if only and cid not in only:
            continue
        if profile not in chk.profiles and "default" not in chk.profiles:
            continue

        missing = [k for k in chk.requires if not collector.available(k)]
        if missing:
            findings.append(Finding(
                check_id=cid, title=chk.title, status=Status.SKIPPED,
                severity=chk.severity, component=chk.component,
                description="No evidence available for this control on this host.",
                detected_value=f"missing evidence: {', '.join(missing)}",
                references=list(chk.references), tags=list(chk.tags),
            ))
            continue

        try:
            result = chk.fn(collector, host, chk)
        except Exception as exc:  # a broken check must not kill the run
            errors.append(f"{cid}: {exc.__class__.__name__}: {exc}")
            findings.append(Finding(
                check_id=cid, title=chk.title, status=Status.ERROR,
                severity=chk.severity, component=chk.component,
                description=f"Check raised {exc.__class__.__name__}: {exc}",
                evidence=[Evidence(source="traceback", content=traceback.format_exc()[-2000:])],
                references=list(chk.references), tags=list(chk.tags),
            ))
            continue

        if result is None:
            continue
        if isinstance(result, Finding):
            findings.append(result)
        else:
            findings.extend(result)

    return findings, errors
