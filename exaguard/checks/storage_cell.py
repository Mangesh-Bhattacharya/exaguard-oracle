"""Exadata Storage Server (cell) controls.

These are the controls that have no equivalent on a generic Linux box: the
cell runs cellsrv, owns the grid disks, and enforces ASM-scoped security.
"""
from __future__ import annotations

import re

from ..core.model import Severity, Status
from .base import check, kv_attribute, mk

C = "storage-cell"


# Note: this control deliberately requires cell_detail rather than cell_keys.
# An EMPTY key list is the failing state ("open security"), so gating on
# cell_keys having content would silently skip the exact case we care about.
@check("EXA-CELL-001", "ASM-scoped or DB-scoped security configured", C, Severity.HIGH,
       requires=("cell_detail",),
       references=("Oracle Exadata System Software User's Guide - Cell Security",),
       tags=("storage", "isolation"))
def asm_scoped_security(col, host, chk):
    text = col.text("cell_keys")
    keys = [line for line in text.splitlines()
            if re.search(r"[0-9a-f]{20,}", line, re.IGNORECASE)]
    configured = bool(keys)
    return mk(chk, Status.PASS if configured else Status.FAIL,
              detected=f"{len(keys)} security key(s) assigned" if configured else "open security",
              expected="at least one ASM-scoped security key",
              description="Cell-level access control between ASM clusters and grid disks.",
              rationale=("With open security, any ASM instance that can reach the storage network "
                         "can open any grid disk on the cell. On a consolidated rack that means one "
                         "compromised database cluster can read another tenant's datafiles "
                         "directly, bypassing every database-level privilege check."),
              remediation=("Create a key with 'cellcli -e create key', assign it to the ASM cluster "
                           "('assign key for ASMCLUSTER1=...'), set availableTo on each grid disk, and "
                           "distribute cellkey.ora to the compute nodes. Do this in a maintenance "
                           "window - a mismatched key takes the grid disks offline."),
              evidence=[col.get("cell_keys")])


@check("EXA-CELL-002", "cellsrv administrative accounts use RBAC roles", C, Severity.MEDIUM,
       requires=("cell_users",),
       references=("Oracle Exadata System Software User's Guide - Cell User Accounts",),
       tags=("storage", "access-control"))
def cell_user_rbac(col, host, chk):
    users_text = col.text("cell_users")
    roles_text = col.text("cell_roles")
    users = re.findall(r"^\s*name:\s*(\S+)", users_text, re.MULTILINE | re.IGNORECASE)
    if not users:
        users = [line.split()[0] for line in users_text.splitlines()
                 if line.strip() and not line.startswith(" ")]
    has_roles = bool(re.search(r"[0-9a-zA-Z_]+", roles_text or ""))
    non_default = [u for u in users if u.lower() not in ("cellmonitor", "celladmin", "root")]
    if not users:
        return None
    if non_default and not has_roles:
        return mk(chk, Status.FAIL,
                  detected=f"{len(non_default)} custom cell user(s), no roles defined",
                  expected="every custom cell user bound to a least-privilege role",
                  description="Cell user accounts exist without RBAC roles.",
                  rationale="Without a role, a cell user inherits broad cellcli privileges, so a "
                            "monitoring credential can alter grid disks and IORM plans.",
                  remediation="Define roles with 'cellcli -e create role', grant only the privileges "
                              "each account needs, then 'grant role' to the user.",
                  evidence=[col.get("cell_users"), col.get("cell_roles")])
    return mk(chk, Status.PASS,
              detected=f"{len(users)} cell user(s), roles defined: {has_roles}",
              expected="least-privilege roles in use",
              description="Cell user accounts and RBAC roles.",
              rationale="Separating monitoring from administration limits what a stolen "
                        "monitoring credential can do.",
              remediation="None required; re-review when accounts are added.",
              evidence=[col.get("cell_users"), col.get("cell_roles")])


@check("EXA-CELL-003", "Storage cell software is not end-of-support", C, Severity.HIGH,
       requires=("imageinfo",),
       references=("Oracle Exadata Database Machine Supported Versions (Doc ID 888828.1)",),
       tags=("patching",))
def image_version(col, host, chk):
    text = col.text("imageinfo")
    version = (kv_attribute(text, "Active image version")
               or kv_attribute(text, "Image version")
               or "")
    kernel = kv_attribute(text, "Active image kernel version") or ""
    status = kv_attribute(text, "Active image status") or ""
    if not version:
        return None
    major = re.match(r"(\d+)\.(\d+)", version)
    stale = False
    if major:
        maj = int(major.group(1))
        # 19.x and below are past their last patch date; 20-22 are in extended/EOL territory.
        stale = maj < 23
    bad_status = status.lower() not in ("", "success")
    severity = Severity.CRITICAL if (major and int(major.group(1)) < 20) else chk.severity
    if stale or bad_status:
        return mk(chk, Status.FAIL, severity=severity,
                  detected=f"image {version} (status: {status or 'unknown'}, kernel {kernel})",
                  expected="a release still receiving Exadata security fixes",
                  description="Exadata System Software image age.",
                  rationale=("Cell software bundles the kernel, firmware and cellsrv. An unpatched "
                             "image carries known remote vulnerabilities in exactly the component "
                             "that has unmediated access to every datafile on the rack."),
                  remediation=("Plan a patchmgr rolling upgrade to a release listed as current in "
                               "Doc ID 888828.1. Confirm the target against your Grid Infrastructure "
                               "and database versions before you start."),
                  evidence=[col.get("imageinfo")])
    return mk(chk, Status.PASS,
              detected=f"image {version}", expected="a supported release",
              description="Exadata System Software image age.",
              rationale="Current images receive cellsrv and firmware security fixes.",
              remediation="None required; track Doc ID 888828.1 each quarter.",
              evidence=[col.get("imageinfo")])


@check("EXA-CELL-004", "Cell HTTPS/REST interface restricted", C, Severity.MEDIUM,
       requires=("cell_detail",), tags=("storage", "attack-surface"))
def cell_rest_interface(col, host, chk):
    text = col.text("cell_detail")
    https = kv_attribute(text, "httpsAccess")
    if https is None:
        return None
    unrestricted = https.strip().lower() in ("all", "*", "0.0.0.0/0")
    return mk(chk, Status.FAIL if unrestricted else Status.PASS,
              detected=f"httpsAccess={https}",
              expected="httpsAccess limited to the management subnet or 'none'",
              description="The cell's RESTful management endpoint reachability.",
              rationale="The REST interface accepts the same administrative operations as cellcli. "
                        "Exposed to every network, it is a direct path to the storage layer.",
              remediation="Restrict it: cellcli -e alter cell httpsAccess='10.0.0.0/24'",
              evidence=[col.get("cell_detail")])


@check("EXA-CELL-005", "Cell alerting is configured to a monitored destination", C, Severity.MEDIUM,
       requires=("cell_detail",), tags=("storage", "monitoring"))
def cell_alerting(col, host, chk):
    text = col.text("cell_detail")
    snmp = kv_attribute(text, "snmpSubscriber") or ""
    mail = kv_attribute(text, "notificationMethod") or ""
    recipient = kv_attribute(text, "smtpToAddr") or ""
    configured = bool(snmp.strip()) or (bool(mail.strip()) and bool(recipient.strip()))
    return mk(chk, Status.PASS if configured else Status.WARN,
              detected=f"notificationMethod={mail or 'unset'}, snmpSubscriber={'set' if snmp.strip() else 'unset'}",
              expected="SNMP trap subscriber or SMTP recipient configured",
              description="Where the cell sends hardware and security alerts.",
              rationale="Disk-level and cellsrv alerts are the earliest warning of both failure and "
                        "tampering. Unrouted alerts mean nobody finds out.",
              remediation="cellcli -e alter cell snmpSubscriber=((host=siem.example.com,port=162)) "
                          "and point notificationPolicy at critical,warning,clear.",
              evidence=[col.get("cell_detail")])


@check("EXA-CELL-006", "All grid disks online and ASM-visible", C, Severity.LOW,
       requires=("cell_griddisk",), tags=("storage", "availability"))
def grid_disk_state(col, host, chk):
    text = col.text("cell_griddisk")
    bad = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        name = parts[0]
        rest = " ".join(parts[1:]).lower()
        if "offline" in rest or "unknown" in rest or "inactive" in rest:
            bad.append(f"{name}:{rest.strip()}")
    return mk(chk, Status.WARN if bad else Status.PASS,
              detected="; ".join(bad[:8]) if bad else "all grid disks online/active",
              expected="asmmodestatus ONLINE, status active",
              description="Grid disk availability as reported by the cell.",
              rationale="An offline grid disk reduces redundancy, which turns the next failure - "
                        "or a deliberate one - into data loss.",
              remediation="Investigate with 'cellcli -e list griddisk detail' and check the ASM "
                          "alert log before any further maintenance.",
              evidence=[col.get("cell_griddisk")])
