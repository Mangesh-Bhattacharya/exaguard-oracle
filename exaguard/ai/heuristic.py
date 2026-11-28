"""The no-model analyser.

Produces the same three-section briefing the LLM is asked for, using rules
instead of generation. Root-cause grouping is what makes it worth having:
twelve findings usually come from three underlying decisions.
"""
from __future__ import annotations

from typing import Dict, List

from ..core.model import Assessment, Finding, Status

# Findings that share a root cause, so they should be fixed as one change.
ROOT_CAUSES: List[Dict] = [
    {
        "name": "SSH daemon configuration on the admin network",
        "ids": {"EXA-OS-001", "EXA-OS-002", "EXA-OS-003"},
        "action": "Rebuild sshd_config from one hardened template and push it to every node with dcli.",
        "outage": "no outage - sshd reload only, but keep an ILOM console session open",
    },
    {
        "name": "Local account hygiene",
        "ids": {"EXA-OS-004", "EXA-OS-005", "EXA-OS-006"},
        "action": "Remove duplicate-UID and passwordless accounts, then enforce ageing policy.",
        "outage": "no outage",
    },
    {
        "name": "Storage layer isolation",
        "ids": {"EXA-CELL-001", "EXA-CELL-004", "EXA-FAB-002"},
        "action": "Configure ASM-scoped security, restrict the cell REST endpoint, and confirm the fabric is not bridged.",
        "outage": "maintenance window - a key mismatch takes grid disks offline",
    },
    {
        "name": "Software currency",
        "ids": {"EXA-CELL-003", "EXA-DB-001"},
        "action": "Plan a patchmgr rolling upgrade of cells and compute nodes to a release current in Doc ID 888828.1.",
        "outage": "rolling - no full outage, but a multi-hour change window per node",
    },
    {
        "name": "Data protection in flight and at rest",
        "ids": {"EXA-NET-001", "EXA-DB-003"},
        "action": "Require AES256 native network encryption and configure a TDE wallet, rolling out as REQUESTED first.",
        "outage": "no outage to enable; encrypting existing tablespaces is IO-heavy",
    },
    {
        "name": "Database listener exposure",
        "ids": {"EXA-NET-002", "EXA-NET-003"},
        "action": "Set ADMIN_RESTRICTIONS_LISTENER=ON and add an invited-nodes allow list.",
        "outage": "listener reload - brief new-connection interruption",
    },
    {
        "name": "Detection and audit trail",
        "ids": {"EXA-OS-007", "EXA-CELL-005", "EXA-OS-010"},
        "action": "Enable auditd, route cell SNMP traps to the SIEM, and fix time synchronisation so events correlate.",
        "outage": "no outage",
    },
    {
        "name": "Out-of-band management access",
        "ids": {"EXA-ILOM-001"},
        "action": "Replace default ILOM accounts with named ones and isolate the ILOM VLAN.",
        "outage": "no outage - do not lose your own access",
    },
    {
        "name": "Network attack surface",
        "ids": {"EXA-OS-008", "EXA-OS-009", "EXA-OS-011"},
        "action": "Enable a host filter scoped to the admin subnet, bind stray services to a single address, and set the kernel network parameters.",
        "outage": "no outage, but test the filter rules against the cluster interconnect first",
    },
]

IMPACT = {
    "EXA-ILOM-001": ("an attacker who reaches the management VLAN can take the node below the "
                     "operating system - mount virtual media, read the console and reset the host, "
                     "which makes every OS and database control on that node moot"),
    "EXA-CELL-001": ("any ASM instance able to reach the storage network can open any grid disk on "
                     "the cell, so one compromised database cluster reads another's datafiles "
                     "directly and no database privilege check is involved"),
    "EXA-OS-004": ("a second UID 0 account is root access that survives rotating root's password "
                   "and is easy to miss in an account review"),
    "EXA-OS-005": ("an account with no password lets anyone reaching a password-accepting service "
                   "log in with no credential at all"),
    "EXA-CELL-003": ("the cell image bundles the kernel, firmware and cellsrv, so an unpatched "
                     "release carries known vulnerabilities in the one component with unmediated "
                     "access to every datafile on the rack"),
    "EXA-DB-003": ("without TDE the datafiles sitting on the cells are plaintext to anyone who can "
                   "read a grid disk, and without auditing there is no record of who read them"),
    "EXA-NET-001": ("SQL*Net in clear text exposes query text, bind values and result sets to "
                    "anyone who can tap the client VLAN - TDE does not cover data in flight"),
    "EXA-OS-001": ("direct root logins remove attribution, so one stolen credential becomes "
                   "untraceable administrative access to the storage grid"),
    "EXA-FAB-002": ("bridging the storage fabric to a routable network turns a single server "
                    "compromise into block-level access to every datafile"),
    "EXA-NET-002": ("an unrestricted listener can be reconfigured over the network, including "
                    "redirecting services and setting the log file path, a known route to "
                    "arbitrary file write"),
}


def _impact_sentence(f: Finding) -> str:
    if f.check_id in IMPACT:
        return IMPACT[f.check_id]
    return (f"{f.title.lower()} is not met, which leaves the control described in "
            f"{f.check_id} unenforced on this host")


def analyse(assessment: Assessment) -> str:
    actionable = [f for f in assessment.findings if f.counts_against_score]
    skipped = assessment.by_status(Status.SKIPPED)
    errored = assessment.by_status(Status.ERROR)
    by_id = {f.check_id: f for f in actionable}

    lines: List[str] = []

    # ---------------- RISK SUMMARY ----------------
    lines.append("RISK SUMMARY")
    if not actionable:
        lines.append(
            f"Every control that could be evaluated on this {assessment.host.get('role', 'host')} "
            f"passed, giving a score of {assessment.score}/100 (grade {assessment.grade}). "
            f"{len(skipped)} control(s) were not evaluated, so this is not a clean bill of health "
            "for the rack - see coverage gaps below."
        )
    else:
        worst = sorted(actionable, key=lambda f: f.severity.rank)[0]
        sev = assessment.severity_counts
        lines.append(
            f"Score {assessment.score}/100 (grade {assessment.grade}) across "
            f"{len(actionable)} open finding(s): {sev['critical']} critical, {sev['high']} high, "
            f"{sev['medium']} medium, {sev['low']} low."
        )
        lines.append(
            f"The most consequential is {worst.check_id} ({worst.title}): "
            f"{_impact_sentence(worst)}."
        )
        if sev["critical"]:
            lines.append(
                "Critical findings are present, which means at least one control failure gives an "
                "attacker a direct path to data or to the platform beneath it. Treat these as "
                "incident-adjacent rather than as routine hardening debt."
            )
        else:
            lines.append(
                "No critical findings, so the posture is one of accumulated hardening debt rather "
                "than an open door; the high-severity items below are still worth a change window."
            )

    # ---------------- REMEDIATION ORDER ----------------
    lines.append("")
    lines.append("REMEDIATION ORDER")
    if not actionable:
        lines.append("1. Nothing to remediate from this run. Close the coverage gaps and re-run.")
    else:
        groups = []
        for cause in ROOT_CAUSES:
            hits = [by_id[i] for i in cause["ids"] if i in by_id]
            if hits:
                rank = min(h.severity.rank for h in hits)
                groups.append((rank, cause, hits))
        covered = {h.check_id for _, _, hits in groups for h in hits}
        for f in actionable:
            if f.check_id not in covered:
                groups.append((f.severity.rank,
                               {"name": f.title,
                                "action": f.remediation.split(". ")[0] + "." if f.remediation else "Review and remediate.",
                                "outage": "assess before changing"},
                               [f]))
        groups.sort(key=lambda g: (g[0], g[1]["name"]))

        for n, (_, cause, hits) in enumerate(groups[:6], start=1):
            ids = ", ".join(sorted(h.check_id for h in hits))
            top = sorted(hits, key=lambda h: h.severity.rank)[0].severity.value
            lines.append(f"{n}. [{ids}] ({top}) {cause['name']} - {cause['action']} "
                         f"Change impact: {cause['outage']}.")
        if len(groups) > 6:
            remaining = sum(len(h) for _, _, h in groups[6:])
            lines.append(f"   ({remaining} further finding(s) of lower severity follow in the report body.)")

    # ---------------- COVERAGE GAPS ----------------
    lines.append("")
    lines.append("COVERAGE GAPS")
    if not skipped and not errored:
        lines.append("Every registered control was evaluated on this host.")
    else:
        groups: Dict[str, List[Finding]] = {}
        for f in skipped:
            groups.setdefault(f.component, []).append(f)
        for component, items in sorted(groups.items()):
            ids = ", ".join(sorted(f.check_id for f in items))
            lines.append(
                f"- {component}: {len(items)} control(s) not evaluated ({ids}). "
                f"{_gap_advice(component)}"
            )
        if errored:
            lines.append(f"- {len(errored)} check(s) failed to execute: "
                         + ", ".join(f.check_id for f in errored)
                         + ". These are tool faults, not findings; re-run with --verbose.")

    return "\n".join(lines)


def _gap_advice(component: str) -> str:
    return {
        "storage-cell": ("Capture 'cellcli -e list cell detail', 'list cellusers detail', "
                         "'list key detail' and 'imageinfo' from each cell into an evidence "
                         "bundle and re-run with --bundle."),
        "db-node": ("Capture 'dbmcli -e list dbserver detail', 'crsctl check crs' and the "
                    "instance parameter file from each compute node."),
        "oracle-net": "Collect sqlnet.ora and listener.ora from $TNS_ADMIN on the compute nodes.",
        "fabric": "Collect 'ibstat' and 'ip -o link' from a compute node and a cell.",
        "ilom": "Collect 'ipmitool user list 1' or the ILOM 'show /SP/users' output per node.",
        "os": "Collect /etc/ssh/sshd_config, /etc/passwd, 'auditctl -s' and 'ss -tulnp'.",
    }.get(component, "Collect the evidence listed for these checks and re-run with --bundle.")
