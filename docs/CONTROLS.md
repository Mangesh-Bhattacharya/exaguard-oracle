# Control reference

Generated from the registry with `exaguard checks --json`. Each control is
scored only when its required evidence is present; otherwise it is reported as
**skipped**, never as passed.

## Status meanings

| Status | Meaning |
|---|---|
| `pass` | the control is met |
| `fail` | the control is not met |
| `warn` | partially met, or met in a way that needs human review |
| `skipped` | no evidence was available, so nothing was concluded |
| `error` | the check itself failed to run (a tool fault, not a finding) |

## Severity weights

| Severity | Score weight | Meaning |
|---|---|---|
| critical | 40 | direct path to data or to the platform beneath the OS |
| high | 20 | significant exposure, or a control whose absence enables lateral movement |
| medium | 8 | meaningful hardening gap |
| low | 3 | hygiene and operational readiness |

A `warn` costs half of a `fail` at the same severity.

## Evidence keys

| Key | Source on a live host |
|---|---|
| `imageinfo` | `imageinfo` |
| `cell_detail` | `cellcli -e list cell detail` |
| `cell_users` | `cellcli -e list cellusers detail` |
| `cell_roles` | `cellcli -e list role detail` |
| `cell_keys` | `cellcli -e list key detail` |
| `cell_griddisk` | `cellcli -e list griddisk attributes name,asmmodestatus,status` |
| `dbserver_detail` | `dbmcli -e list dbserver detail` |
| `crs_status` | `crsctl check crs` |
| `ibstat` | `ibstat` |
| `ip_link` | `ip -o link` |
| `auditctl` | `auditctl -s` |
| `firewalld` | `firewall-cmd --state` |
| `iptables` | `iptables -S` |
| `listening` | `ss -tulnp` |
| `chrony` | `chronyc tracking` |
| `ilom_users` | `ipmitool user list 1` |
| `sshd_config` | `/etc/ssh/sshd_config` |
| `passwd` | `/etc/passwd` |
| `login_defs` | `/etc/login.defs` |
| `sysctl` | `/etc/sysctl.conf` |
| `sqlnet_ora` | `$TNS_ADMIN/sqlnet.ora` |
| `listener_ora` | `$TNS_ADMIN/listener.ora` |
| `init_params` | instance parameter file |

## Adding a control

```python
from ..core.model import Severity, Status
from .base import check, directive, mk

@check("EXA-OS-012", "Short control title", "os", Severity.MEDIUM,
       requires=("sshd_config",),
       references=("CIS Oracle Linux 7 x.y.z",),
       tags=("ssh",))
def my_control(col, host, chk):
    value = directive(col.text("sshd_config"), "MaxAuthTries", "6")
    ok = value.isdigit() and int(value) <= 4
    return mk(chk, Status.PASS if ok else Status.FAIL,
              detected=value, expected="4 or fewer",
              description="What the setting controls.",
              rationale="Why it matters on Exadata specifically.",
              remediation="The exact change, and what it might break.",
              evidence=[col.get("sshd_config")])
```

Return `None` for "not applicable on this host". Return a list to emit several
findings. A raised exception is captured as an `error` finding and does not stop
the run — but add a test to `tests/test_checks.py` for the good and bad cases
either way.
