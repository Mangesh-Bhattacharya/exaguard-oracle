"""ILOM / service processor controls."""
from __future__ import annotations

from ..core.model import Severity, Status
from .base import check, mk

C = "ilom"

DEFAULT_ILOM_USERS = {"root", "admin", "oracle", "ilom-admin", "ilom-operator"}


@check("EXA-ILOM-001", "No default service processor accounts enabled", C, Severity.CRITICAL,
       requires=("ilom_users",),
       references=("Oracle ILOM Security Guide",), tags=("ilom", "authentication"))
def ilom_default_accounts(col, host, chk):
    text = col.text("ilom_users")
    found = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].isdigit():
            name = parts[1].strip()
            if name.lower() in DEFAULT_ILOM_USERS:
                found.append(name)
    if not any(p.split()[:1] and p.split()[0].isdigit() for p in text.splitlines()):
        return None
    return mk(chk, Status.FAIL if found else Status.PASS,
              detected=", ".join(sorted(set(found))) if found else "no default account names",
              expected="default accounts renamed or disabled, named admins only",
              description="Factory-default accounts on the service processor.",
              rationale=("ILOM sits below the operating system. An attacker with ILOM access can "
                         "mount virtual media, reset the host and read the console - every OS and "
                         "database control on the node becomes irrelevant. Default credentials on "
                         "ILOM are the single highest-leverage weakness on a rack."),
              remediation=("Create named ILOM accounts, set strong unique passwords, disable or "
                           "rename the defaults, and put the ILOM network on an isolated management "
                           "VLAN with no internet path."),
              evidence=[col.get("ilom_users")])
