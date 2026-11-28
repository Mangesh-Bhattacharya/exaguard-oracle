"""OS-level controls. These apply to Exadata compute nodes and storage cells
(both run Oracle Linux) and also give useful signal on any Linux host.
"""
from __future__ import annotations

import re

from ..core.model import Severity, Status
from .base import check, directive, ini_value, mk

C = "os"


@check("EXA-OS-001", "SSH root login disabled", C, Severity.HIGH,
       requires=("sshd_config",),
       references=("CIS Oracle Linux 7 5.2.8", "Oracle Exadata Security Guide"),
       tags=("access-control", "ssh"))
def ssh_root_login(col, host, chk):
    text = col.text("sshd_config")
    value = directive(text, "PermitRootLogin", "yes")  # OpenSSH default when absent
    ok = str(value).lower() in ("no", "prohibit-password", "forced-commands-only")
    return mk(chk, Status.PASS if ok else Status.FAIL,
              detected=str(value), expected="no (or prohibit-password)",
              description="Direct interactive SSH access as root.",
              rationale=("Exadata cells and DB nodes are administered by named accounts. "
                         "Direct root logins destroy attribution and let a single stolen "
                         "credential own the storage grid."),
              remediation="Set 'PermitRootLogin no' in /etc/ssh/sshd_config, then reload sshd. "
                          "Administer through named accounts with sudo and keep a console "
                          "break-glass path (ILOM) before you lock yourself out.",
              evidence=[col.get("sshd_config")])


@check("EXA-OS-002", "SSH password authentication disabled", C, Severity.MEDIUM,
       requires=("sshd_config",),
       references=("CIS Oracle Linux 7 5.2.10",), tags=("ssh", "authentication"))
def ssh_password_auth(col, host, chk):
    text = col.text("sshd_config")
    value = directive(text, "PasswordAuthentication", "yes")
    ok = str(value).lower() == "no"
    return mk(chk, Status.PASS if ok else Status.WARN,
              detected=str(value), expected="no",
              description="Password-based SSH authentication.",
              rationale="Key-based auth removes the whole password-guessing surface from the "
                        "management network, which on Exadata is often flat and trusted.",
              remediation="Deploy SSH keys for admin accounts (dcli -g all_group -k), then set "
                          "'PasswordAuthentication no' and reload sshd.",
              evidence=[col.get("sshd_config")])


@check("EXA-OS-003", "SSH protocol 2 ciphers and MACs are modern", C, Severity.MEDIUM,
       requires=("sshd_config",), references=("CIS Oracle Linux 7 5.2.11",),
       tags=("ssh", "cryptography"))
def ssh_weak_crypto(col, host, chk):
    text = col.text("sshd_config")
    ciphers = directive(text, "Ciphers", "") or ""
    macs = directive(text, "MACs", "") or ""
    weak_cipher = re.findall(r"\b(3des-cbc|arcfour\w*|blowfish-cbc|cast128-cbc|aes\d+-cbc)\b",
                             ciphers, re.IGNORECASE)
    weak_mac = re.findall(r"\b(hmac-md5\S*|hmac-sha1-96|umac-64\S*|hmac-ripemd160)\b",
                          macs, re.IGNORECASE)
    weak = weak_cipher + weak_mac
    if not ciphers and not macs:
        return mk(chk, Status.WARN, detected="not explicitly configured",
                  expected="explicit modern Ciphers/MACs",
                  description="SSH cipher and MAC selection is left at the build default.",
                  rationale="Relying on the vendor default means a patch or image upgrade can "
                            "silently re-enable a legacy algorithm.",
                  remediation="Pin 'Ciphers aes256-gcm@openssh.com,aes256-ctr' and "
                              "'MACs hmac-sha2-512,hmac-sha2-256' in sshd_config.",
                  evidence=[col.get("sshd_config")])
    return mk(chk, Status.FAIL if weak else Status.PASS,
              detected=", ".join(weak) if weak else "modern algorithms only",
              expected="no CBC/MD5/SHA1-96/arcfour algorithms",
              description="Legacy SSH cryptographic algorithms offered by the daemon.",
              rationale="CBC-mode and MD5-based constructions are vulnerable to known "
                        "plaintext-recovery and forgery attacks.",
              remediation="Remove the listed algorithms from the Ciphers/MACs directives.",
              evidence=[col.get("sshd_config")])


@check("EXA-OS-004", "No non-root accounts with UID 0", C, Severity.CRITICAL,
       requires=("passwd",), references=("CIS Oracle Linux 7 6.2.5",),
       tags=("access-control", "privilege"))
def uid_zero_accounts(col, host, chk):
    text = col.text("passwd")
    extras = []
    for line in text.splitlines():
        parts = line.split(":")
        if len(parts) >= 4 and parts[2] == "0" and parts[0] != "root":
            extras.append(parts[0])
    return mk(chk, Status.FAIL if extras else Status.PASS,
              detected=", ".join(extras) if extras else "root only",
              expected="root only",
              description="Accounts sharing root's UID.",
              rationale="A second UID 0 account is a persistence mechanism that survives "
                        "password rotation on root and is easy to miss in an audit.",
              remediation="Change the account's UID or remove it, then review how it was created.",
              evidence=[col.get("passwd")])


@check("EXA-OS-005", "Shared or empty-password accounts absent", C, Severity.HIGH,
       requires=("passwd",), references=("CIS Oracle Linux 7 6.2.1",),
       tags=("authentication",))
def empty_passwords(col, host, chk):
    text = col.text("passwd")
    bad = []
    for line in text.splitlines():
        parts = line.split(":")
        if len(parts) >= 2 and parts[1] == "":
            bad.append(parts[0])
    return mk(chk, Status.FAIL if bad else Status.PASS,
              detected=", ".join(bad) if bad else "none",
              expected="no account with an empty password field",
              description="Local accounts that authenticate with no password.",
              rationale="An empty password field in /etc/passwd lets anyone with network "
                        "access to a password-accepting service log in unauthenticated.",
              remediation="Lock the account (passwd -l) or set a password; shadow the hash.",
              evidence=[col.get("passwd")])


@check("EXA-OS-006", "Password ageing policy enforced", C, Severity.LOW,
       requires=("login_defs",), references=("CIS Oracle Linux 7 5.4.1",),
       tags=("authentication",))
def password_ageing(col, host, chk):
    text = col.text("login_defs")
    max_days = ini_value(text, "PASS_MAX_DAYS")
    min_len = ini_value(text, "PASS_MIN_LEN")
    issues = []
    try:
        if max_days is None or int(max_days) > 90:
            issues.append(f"PASS_MAX_DAYS={max_days}")
    except ValueError:
        issues.append(f"PASS_MAX_DAYS={max_days!r}")
    if min_len is not None and min_len.isdigit() and int(min_len) < 12:
        issues.append(f"PASS_MIN_LEN={min_len}")
    return mk(chk, Status.WARN if issues else Status.PASS,
              detected="; ".join(issues) if issues else f"PASS_MAX_DAYS={max_days}",
              expected="PASS_MAX_DAYS <= 90, minimum length >= 12",
              description="Local password ageing and length policy.",
              rationale="Exadata local accounts are long-lived and rarely rotated; the policy "
                        "is the only thing that forces the issue.",
              remediation="Set PASS_MAX_DAYS 90 and PASS_MIN_LEN 12 in /etc/login.defs and "
                          "apply chage to existing accounts.",
              evidence=[col.get("login_defs")])


@check("EXA-OS-007", "Linux audit subsystem active", C, Severity.MEDIUM,
       requires=("auditctl",), references=("CIS Oracle Linux 7 4.1.1.1",),
       tags=("logging", "forensics"))
def auditd_enabled(col, host, chk):
    text = col.text("auditctl")
    m = re.search(r"enabled\s+(\d+)", text)
    enabled = m.group(1) if m else None
    ok = enabled in ("1", "2")
    return mk(chk, Status.PASS if ok else Status.FAIL,
              detected=f"enabled={enabled}" if enabled else "could not determine",
              expected="enabled=1 or 2 (immutable)",
              description="Kernel audit log collection.",
              rationale="Without auditd there is no record of privileged activity on the cell, "
                        "so a storage-layer compromise leaves no trail to reconstruct.",
              remediation="systemctl enable --now auditd and ship the logs off-box to a SIEM.",
              evidence=[col.get("auditctl")])


@check("EXA-OS-008", "Host packet filtering in place", C, Severity.MEDIUM,
       references=("Oracle Exadata Security Guide",), tags=("network",))
def host_firewall(col, host, chk):
    fw = col.text("firewalld").strip().lower()
    ipt = col.text("iptables")
    if fw.startswith("running"):
        return mk(chk, Status.PASS, detected="firewalld running",
                  expected="a host filter restricting management access",
                  description="Host-based packet filtering.",
                  rationale="Defence in depth for the management network.",
                  remediation="None required; review the zone rules periodically.",
                  evidence=[col.get("firewalld")])
    rules = [line for line in ipt.splitlines() if line.strip().startswith("-A")]
    if rules:
        return mk(chk, Status.PASS, detected=f"{len(rules)} iptables rules",
                  expected="a host filter restricting management access",
                  description="Host-based packet filtering.",
                  rationale="Defence in depth for the management network.",
                  remediation="None required; confirm the default policy is DROP.",
                  evidence=[col.get("iptables")])
    if not fw and not ipt.strip():
        return None  # no evidence either way -> stay quiet rather than guess
    return mk(chk, Status.WARN, detected="no active filter detected",
              expected="a host filter restricting management access",
              description="Host-based packet filtering appears inactive.",
              rationale=("Exadata management interfaces frequently sit on a flat admin VLAN. "
                         "A host filter is the last control between a compromised jump host "
                         "and cellsrv."),
              remediation="Enable firewalld with a zone that permits only the admin subnet to "
                          "22/tcp, 7879/tcp (cellsrv) and the ILOM ports.",
              evidence=[col.get("firewalld"), col.get("iptables")])


@check("EXA-OS-009", "No unexpected services listening on all interfaces", C, Severity.MEDIUM,
       requires=("listening",), tags=("network", "attack-surface"))
def listening_services(col, host, chk):
    text = col.text("listening")
    EXPECTED_PORTS = {"22", "7879", "1521", "1522", "5054", "7060", "123", "162", "161", "2049"}
    exposed = []
    for line in text.splitlines():
        if not re.match(r"^\s*(tcp|udp)", line, re.IGNORECASE):
            continue
        m = re.search(r"(0\.0\.0\.0|\*|\[::\]):(\d+)", line)
        if not m:
            continue
        port = m.group(2)
        if port not in EXPECTED_PORTS:
            proc = re.search(r'users:\(\("([^"]+)"', line)
            exposed.append(f"{port}/{proc.group(1) if proc else 'unknown'}")
    exposed = sorted(set(exposed))
    return mk(chk, Status.WARN if exposed else Status.PASS,
              detected=", ".join(exposed) if exposed else "only expected ports",
              expected="only SSH, cellsrv, listener, NTP and monitoring ports wildcard-bound",
              description="Services bound to every interface.",
              rationale="Each wildcard-bound listener is reachable from the client, backup and "
                        "admin networks at once, widening the blast radius of one exploit.",
              remediation="Bind the listed services to a specific management address or disable "
                          "them; verify with 'ss -tulnp'.",
              evidence=[col.get("listening")])


@check("EXA-OS-010", "Time synchronisation healthy", C, Severity.LOW,
       requires=("chrony",), tags=("logging",))
def time_sync(col, host, chk):
    text = col.text("chrony")
    stratum = re.search(r"Stratum\s*:\s*(\d+)", text)
    ref = re.search(r"Reference ID\s*:\s*(\S+)", text)
    bad = (stratum and int(stratum.group(1)) >= 10) or (ref and ref.group(1) in ("00000000", "7F7F0101"))
    return mk(chk, Status.WARN if bad else Status.PASS,
              detected=f"stratum={stratum.group(1) if stratum else '?'}",
              expected="synchronised to an upstream source",
              description="NTP/chrony synchronisation state.",
              rationale="Correlating a cell event with a database audit record requires the "
                        "clocks to agree; unsynchronised nodes make incident timelines useless.",
              remediation="Point chronyd at the site NTP servers and confirm with 'chronyc sources'.",
              evidence=[col.get("chrony")])


@check("EXA-OS-011", "Kernel network parameters hardened", C, Severity.LOW,
       requires=("sysctl",), references=("CIS Oracle Linux 7 3.2",), tags=("network",))
def kernel_params(col, host, chk):
    text = col.text("sysctl")
    wanted = {
        "net.ipv4.conf.all.accept_source_route": "0",
        "net.ipv4.conf.all.accept_redirects": "0",
        "net.ipv4.conf.all.rp_filter": "1",
        "net.ipv4.tcp_syncookies": "1",
    }
    wrong = []
    for key, expect in wanted.items():
        got = ini_value(text, key)
        if got is None:
            wrong.append(f"{key}=unset")
        elif got.strip() != expect:
            wrong.append(f"{key}={got}")
    return mk(chk, Status.WARN if wrong else Status.PASS,
              detected="; ".join(wrong) if wrong else "all four parameters hardened",
              expected="source routing and redirects off, rp_filter and syncookies on",
              description="Network-stack kernel parameters.",
              rationale="Source-routed and redirected traffic can be used to pivot between the "
                        "client and admin networks that an Exadata node bridges.",
              remediation="Add the parameters to /etc/sysctl.d/99-exaguard.conf and run 'sysctl -p'. "
                          "On a compute node, confirm the change against Oracle's supported "
                          "parameter list before applying.",
              evidence=[col.get("sysctl")])
