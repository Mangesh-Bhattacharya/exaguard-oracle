"""Oracle Net (listener / sqlnet) controls."""
from __future__ import annotations

import re

from ..core.model import Severity, Status
from .base import check, ini_value, mk

C = "oracle-net"


@check("EXA-NET-001", "Native network encryption required for client traffic", C, Severity.HIGH,
       requires=("sqlnet_ora",),
       references=("Oracle Database Security Guide - Configuring Network Data Encryption",),
       tags=("encryption", "network"))
def sqlnet_encryption(col, host, chk):
    text = col.text("sqlnet_ora")
    server_mode = ini_value(text, "SQLNET.ENCRYPTION_SERVER")
    algos = ini_value(text, "SQLNET.ENCRYPTION_TYPES_SERVER") or ""
    checksum = ini_value(text, "SQLNET.CRYPTO_CHECKSUM_SERVER")
    issues = []
    if (server_mode or "").lower() not in ("required", "requested"):
        issues.append(f"SQLNET.ENCRYPTION_SERVER={server_mode or 'unset'}")
    weak = re.findall(r"\b(des|des40|3des112|rc4_\d+)\b", algos, re.IGNORECASE)
    if weak:
        issues.append("weak algorithms: " + ", ".join(weak))
    if (checksum or "").lower() not in ("required", "requested"):
        issues.append(f"SQLNET.CRYPTO_CHECKSUM_SERVER={checksum or 'unset'}")
    return mk(chk, Status.FAIL if issues else Status.PASS,
              detected="; ".join(issues) if issues else f"encryption={server_mode}, algorithms={algos or 'default'}",
              expected="ENCRYPTION_SERVER=REQUIRED with AES256 and SHA256 checksums",
              description="Encryption of SQL*Net traffic between clients and the database.",
              rationale=("Exadata client traffic usually crosses a shared 10/25GbE client network. "
                         "Unencrypted SQL*Net exposes query text, bind values and result sets to "
                         "anyone who can tap that VLAN - TDE does not protect data in flight."),
              remediation=("In sqlnet.ora set SQLNET.ENCRYPTION_SERVER=REQUIRED, "
                           "SQLNET.ENCRYPTION_TYPES_SERVER=(AES256), "
                           "SQLNET.CRYPTO_CHECKSUM_SERVER=REQUIRED and "
                           "SQLNET.CRYPTO_CHECKSUM_TYPES_SERVER=(SHA256). Roll it out as REQUESTED "
                           "first so older clients are identified before you enforce."),
              evidence=[col.get("sqlnet_ora")])


@check("EXA-NET-002", "Listener does not permit remote administration", C, Severity.HIGH,
       requires=("listener_ora",),
       references=("CIS Oracle Database 19c 2.2",), tags=("network", "access-control"))
def listener_admin(col, host, chk):
    text = col.text("listener_ora")
    issues = []
    got = ini_value(text, "ADMIN_RESTRICTIONS_LISTENER")
    if (got or "").upper() != "ON":
        issues.append(f"ADMIN_RESTRICTIONS_LISTENER={got or 'unset'}")
    if re.search(r"^\s*DYNAMIC_REGISTRATION_LISTENER\s*=\s*ON", text, re.MULTILINE | re.IGNORECASE):
        issues.append("DYNAMIC_REGISTRATION_LISTENER=ON")
    return mk(chk, Status.FAIL if issues else Status.PASS,
              detected="; ".join(issues) if issues else "ADMIN_RESTRICTIONS_LISTENER=ON",
              expected="ADMIN_RESTRICTIONS_LISTENER=ON",
              description="Runtime modification of the listener over the network.",
              rationale="With admin restrictions off, anyone who can reach the listener port can "
                        "alter its configuration, including redirecting services or writing to the "
                        "log file path - a known route to arbitrary file write.",
              remediation="Add ADMIN_RESTRICTIONS_LISTENER=ON to listener.ora and reload the "
                          "listener (lsnrctl reload).",
              evidence=[col.get("listener_ora")])


@check("EXA-NET-003", "Valid-node checking limits who may connect", C, Severity.MEDIUM,
       requires=("sqlnet_ora",),
       references=("Oracle Database Net Services Reference - TCP.VALIDNODE_CHECKING",),
       tags=("network", "access-control"))
def valid_node_checking(col, host, chk):
    text = col.text("sqlnet_ora")
    enabled = (ini_value(text, "TCP.VALIDNODE_CHECKING") or "").lower() == "yes"
    invited = ini_value(text, "TCP.INVITED_NODES") or ""
    excluded = ini_value(text, "TCP.EXCLUDED_NODES") or ""
    if enabled and (invited or excluded):
        return mk(chk, Status.PASS,
                  detected=f"validnode_checking=yes, invited={'set' if invited else 'unset'}",
                  expected="validnode checking on with an invited-nodes list",
                  description="Network-level allow-listing of database clients.",
                  rationale="Restricts the database to known application tiers.",
                  remediation="None required; keep the invited list under change control.",
                  evidence=[col.get("sqlnet_ora")])
    return mk(chk, Status.WARN,
              detected=f"validnode_checking={'yes' if enabled else 'no/unset'}, no node list",
              expected="TCP.VALIDNODE_CHECKING=YES with TCP.INVITED_NODES",
              description="Network-level allow-listing of database clients.",
              rationale=("On a consolidated Exadata rack the client network often reaches far more "
                         "hosts than the application tier. Valid-node checking is a cheap control "
                         "that stops a compromised unrelated server from even completing a "
                         "connection handshake."),
              remediation=("Set TCP.VALIDNODE_CHECKING=YES and TCP.INVITED_NODES=(app1,app2,...) in "
                           "sqlnet.ora, then reload the listener. List every scan/VIP address or you "
                           "will lock out the cluster."),
              evidence=[col.get("sqlnet_ora")])
