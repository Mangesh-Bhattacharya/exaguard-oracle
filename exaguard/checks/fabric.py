"""Storage fabric (InfiniBand / RoCE) controls."""
from __future__ import annotations

import re

from ..core.model import Severity, Status
from .base import check, mk

C = "fabric"


@check("EXA-FAB-001", "Storage fabric links are active", C, Severity.MEDIUM,
       requires=("ibstat",), tags=("fabric", "availability"))
def fabric_links(col, host, chk):
    text = col.text("ibstat")
    # "State:" must not also capture "Physical state:", which is a different
    # field with a different vocabulary (LinkUp/Disabled vs Active/Down).
    states = re.findall(r"^[ \t]*State:\s*(\w+)", text, re.IGNORECASE | re.MULTILINE)
    phys = re.findall(r"^[ \t]*Physical state:\s*([\w ]+)", text,
                      re.IGNORECASE | re.MULTILINE)
    if not states:
        return None
    down = [s for s in states if s.lower() != "active"]
    return mk(chk, Status.WARN if down else Status.PASS,
              detected=f"{len(states)} port(s), {len(down)} not active; physical={ {p.strip() for p in phys} }",
              expected="all ports Active / LinkUp",
              description="InfiniBand or RoCE port state on the storage fabric.",
              rationale=("A degraded fabric both reduces redundancy and forces traffic onto fewer "
                         "paths, which makes a single tap or misconfigured switch port a much more "
                         "effective interception point."),
              remediation="Check the switch port and cabling; on RoCE verify the PFC/DSCP settings "
                          "match Oracle's documented values.",
              evidence=[col.get("ibstat")])


@check("EXA-FAB-002", "Storage network is not bridged to a routable network", C, Severity.HIGH,
       requires=("ip_link",), tags=("fabric", "segmentation"))
def fabric_isolation(col, host, chk):
    text = col.text("ip_link")
    bridges = re.findall(r"^\d+:\s*(\S+?):.*\bbridge\b", text, re.MULTILINE | re.IGNORECASE)
    forwarding = [b for b in bridges if not b.startswith(("docker", "virbr", "podman"))]
    storage_ifaces = re.findall(r"^\d+:\s*(ib\d+|re\d+|stor\S*):", text, re.MULTILINE | re.IGNORECASE)
    if not storage_ifaces:
        return None
    return mk(chk, Status.WARN if forwarding else Status.PASS,
              detected=(f"storage interfaces {', '.join(storage_ifaces)}; "
                        f"bridges present: {', '.join(forwarding) if forwarding else 'none'}"),
              expected="no bridge or router between the storage fabric and client networks",
              description="Segmentation of the private storage network.",
              rationale=("The storage fabric carries unauthenticated iDB traffic between the "
                         "database nodes and cellsrv. Anything that routes or bridges it to a "
                         "general-purpose network turns a server compromise into direct block-level "
                         "access to every datafile."),
              remediation="Remove the bridge, or confirm it is confined to local virtualisation and "
                          "cannot forward storage-subnet traffic. Keep the fabric non-routed.",
              evidence=[col.get("ip_link")])
