"""Exadata compute (database) node controls."""
from __future__ import annotations

import re

from ..core.model import Severity, Status
from .base import check, kv_attribute, mk

C = "db-node"


@check("EXA-DB-001", "Compute node image is supported", C, Severity.HIGH,
       requires=("dbserver_detail",),
       references=("Oracle Doc ID 888828.1",), tags=("patching",))
def dbnode_image(col, host, chk):
    text = col.text("dbserver_detail")
    version = kv_attribute(text, "releaseVersion") or kv_attribute(text, "kernelVersion") or ""
    if not version:
        return None
    m = re.match(r"(\d+)\.(\d+)", version)
    stale = bool(m) and int(m.group(1)) < 23
    return mk(chk, Status.FAIL if stale else Status.PASS,
              detected=f"releaseVersion={version}",
              expected="a release still receiving Exadata security fixes",
              description="Compute node Exadata software release.",
              rationale="The compute node image carries the kernel and OFED/RoCE stack that the "
                        "storage fabric depends on; unpatched, it is reachable from every database "
                        "client network.",
              remediation="Schedule a patchmgr -dbnodes rolling update to a current release.",
              evidence=[col.get("dbserver_detail")])


@check("EXA-DB-002", "Grid Infrastructure stack is healthy", C, Severity.MEDIUM,
       requires=("crs_status",), tags=("availability",))
def crs_health(col, host, chk):
    text = col.text("crs_status").lower()
    online = "online" in text and "offline" not in text
    return mk(chk, Status.PASS if online else Status.WARN,
              detected=col.text("crs_status").strip()[:200] or "unknown",
              expected="CRS, CSS and EVM all online",
              description="Oracle Clusterware service state.",
              rationale="A partially-down stack often means a node was patched or restarted "
                        "outside change control, and security settings may not have been reapplied.",
              remediation="Run 'crsctl check cluster -all' and review the Clusterware alert log.",
              evidence=[col.get("crs_status")])


@check("EXA-DB-003", "Database instance parameters enforce auditing and encryption", C, Severity.HIGH,
       requires=("init_params",),
       references=("CIS Oracle Database 19c", "Oracle Database Security Guide"),
       tags=("database", "audit", "encryption"))
def db_security_params(col, host, chk):
    text = col.text("init_params")
    def param(name):
        m = re.search(rf"^\s*\*?\.?{re.escape(name)}\s*=\s*'?([^'\s]+)'?",
                      text, re.MULTILINE | re.IGNORECASE)
        return m.group(1) if m else None

    issues = []
    audit_trail = param("audit_trail")
    if audit_trail and audit_trail.lower() == "none":
        issues.append("audit_trail=NONE")
    remote_os_auth = param("remote_os_authent")
    if remote_os_auth and remote_os_auth.lower() in ("true", "yes"):
        issues.append("remote_os_authent=TRUE")
    sec_priv = param("_trace_files_public")
    if sec_priv and sec_priv.lower() == "true":
        issues.append("_trace_files_public=TRUE")
    wallet = param("wallet_root") or param("encryption_wallet_location")
    if not wallet:
        issues.append("no TDE wallet configured (wallet_root unset)")
    sec_login = param("sec_max_failed_login_attempts")
    if sec_login and sec_login.isdigit() and int(sec_login) > 10:
        issues.append(f"sec_max_failed_login_attempts={sec_login}")

    return mk(chk, Status.FAIL if issues else Status.PASS,
              detected="; ".join(issues) if issues else "audit, TDE and auth parameters set",
              expected="unified auditing on, remote_os_authent FALSE, TDE wallet configured",
              description="Security-relevant database instance parameters.",
              rationale=("Exadata gives you Hybrid Columnar Compression and Smart Scan on data that "
                         "is only as protected as the instance settings. Without TDE the datafiles "
                         "on the cells are plaintext to anyone who can read a grid disk; without "
                         "auditing there is no record of who read what."),
              remediation=("Enable unified auditing, set REMOTE_OS_AUTHENT=FALSE, configure "
                           "WALLET_ROOT plus TDE_CONFIGURATION and encrypt the tablespaces. Test in "
                           "a non-production CDB first - enabling TDE on existing tablespaces is an "
                           "online-but-IO-heavy operation."),
              evidence=[col.get("init_params")])
