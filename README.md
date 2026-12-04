<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/banner-light.svg">
  <img alt="ExaGuard — Oracle Exadata security assessment" src="docs/assets/banner-light.svg" width="100%">
</picture>

<br>

[![CI](https://github.com/Mangesh-Bhattacharya/exaguard-oracle/actions/workflows/ci.yml/badge.svg)](https://github.com/Mangesh-Bhattacharya/exaguard-oracle/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.9%20%E2%86%92%203.13-0F4C4A?style=flat-square)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/dependencies-none-0F4C4A?style=flat-square)](pyproject.toml)
[![Tests](https://img.shields.io/badge/tests-97-0F4C4A?style=flat-square)](tests/)
[![Platforms](https://img.shields.io/badge/windows%20%C2%B7%20macos%20%C2%B7%20linux-35302A?style=flat-square)](#windows-macos-and-linux)
[![License](https://img.shields.io/badge/license-MIT-35302A?style=flat-square)](LICENSE)

**[Live demo](https://mangesh-bhattacharya.github.io/exaguard-oracle/)** &nbsp;·&nbsp;
[Quickstart](#quickstart) &nbsp;·&nbsp;
[Control library](#control-library) &nbsp;·&nbsp;
[The local advisor](#the-local-advisor) &nbsp;·&nbsp;
[Evidence bundles](#evidence-bundles) &nbsp;·&nbsp;
[Limitations](#limitations)

</div>

---

ExaGuard runs 26 deterministic security controls against an Exadata rack — storage cells, compute
nodes, the RoCE fabric, Oracle Net and the ILOM service processors — then uses a **free, local**
language model to turn the raw finding list into a prioritised remediation order.

Nothing leaves the machine. No API key, no account, no cloud service anywhere in the design. If no
model is installed, a rule-based analyser produces the same briefing, so the tool is still useful on
an air-gapped admin host.

```console
$ exaguard scan --bundle ./exacel01-bundle --verbose

SCORE 15/100   GRADE F
  open findings: critical=3  high=8  medium=9  low=3
  checks: 3 pass, 13 fail, 10 warn, 0 skipped, 0 error

 [FAIL ] CRITICAL EXA-ILOM-001  No default service processor accounts enabled
         found    : oracle, root
         expected : defaults renamed or disabled, named admins only
         why      : ILOM sits below the operating system. An attacker with ILOM
                    access can mount virtual media, reset the host and read the
                    console - every OS and database control on the node becomes
                    irrelevant.
```

## Why it exists

Exadata is usually audited as if it were a Linux box with a database on it. It isn't. The storage
cells run their own software stack with their own RBAC and their own access-control model, and the
ILOM sits *beneath* the operating system. Three of the highest-impact weaknesses on a rack are
invisible to a generic CIS Linux scan:

| | What ExaGuard finds | What an OS-level scan sees |
|---|---|---|
| **`EXA-CELL-001`** | No ASM-scoped security key, so any ASM instance reaching the storage network can open any grid disk — one compromised cluster reads another tenant's datafiles, consulting no database privilege at all | A healthy Oracle Linux host with current packages |
| **`EXA-ILOM-001`** | Factory accounts live on the service processor, below the OS: virtual media, power control and console access | Nothing. ILOM is a separate processor on a separate network |
| **`EXA-CELL-003`** | An end-of-support cell image, which bundles the kernel, firmware and cellsrv as one versioned unit | Package versions, which the image upgrades independently |

## Quickstart

Python 3.9 or newer. No third-party dependencies.

```bash
git clone https://github.com/Mangesh-Bhattacharya/exaguard-oracle.git
cd exaguard-oracle
pip install -e .

exaguard doctor               # what this host can assess, and which AI runtimes are up
exaguard scan --demo --verbose   # a sample rack, no Oracle software required
```

> [!TIP]
> `exaguard scan --demo` ships a synthetic two-cell rack inside the package. It deliberately mixes
> met and unmet controls, so you can exercise the whole pipeline before pointing it at anything real.

## How a run works

```mermaid
flowchart LR
    A["<b>Collect</b><br/>live host · bundle · demo"] --> B["<b>26 checks</b><br/>deterministic<br/>pass / fail / warn / skip"]
    B --> C["<b>Findings</b><br/>detected · expected<br/>rationale · remediation"]
    C --> D["<b>Advisor</b><br/>group by root cause<br/>order the repairs"]
    C --> E["<b>Report</b><br/>console · html · md<br/>json · sarif"]
    D --> E
    E --> F["<b>Exit code</b><br/>--fail-on threshold"]

    classDef box fill:#FBFAF7,stroke:#9E9583,stroke-width:1px,color:#1F1C17;
    classDef acc fill:#D6E4E2,stroke:#0F4C4A,stroke-width:1px,color:#0F3B39;
    class A,B,C,E,F box;
    class D acc;
```

The split matters: **findings come only from the checks**, so two runs on the same evidence produce
an identical score. The model never creates, removes or re-rates one.

## The local advisor

Set-up is one command. ExaGuard finds the runtime on its own.

```bash
ollama pull qwen2.5:3b-instruct
exaguard scan --demo            # the model is detected automatically
```

| Backend | Covers | Endpoint |
|---|---|---|
| `ollama` | Ollama | `http://127.0.0.1:11434` |
| `openai` | llama.cpp `llama-server`, LM Studio, vLLM, Jan, GPT4All | `http://127.0.0.1:8080/v1` |
| `heuristic` | nothing — no model required | n/a |

### What the model is and is not allowed to do

This is the part worth reading before you trust the output.

| | |
|---|---|
| **Sent to the model** | Check IDs, titles, statuses, and the short detected/expected strings |
| **Withheld by default** | `sshd_config`, `/etc/passwd`, cellcli output, cell security keys, management IPs, hostnames, `listener.ora`, `sqlnet.ora`, instance parameters, ILOM account listings |
| **Cannot be changed by it** | A finding's status, severity, or the score — asserted by `test_advisor_never_changes_a_finding` |
| **On failure** | Unreachable, slow or truncated output falls back to the rule-based analyser, and the report says so |

Pass `--ai-include-evidence` to send raw evidence as well. Even then it goes to a model on your own
machine — but an evidence bundle is close to a configuration dump of a production rack, so the
default is to keep it where it was collected.

A 3B model is enough here. It is sequencing and explaining a structured list, not discovering
vulnerabilities.

## Control library

26 controls across six components. `exaguard checks` lists them.

| Component | Controls | Covers |
|---|:--:|---|
| `storage-cell` | 6 | ASM-scoped security, cell RBAC roles, image currency, REST exposure, alert routing, grid disk state |
| `os` | 11 | SSH root login and ciphers, duplicate UID 0, empty passwords, auditd, host firewall, listening services, kernel parameters |
| `oracle-net` | 3 | Native network encryption, listener admin restrictions, valid-node checking |
| `db-node` | 3 | Compute node image, Clusterware health, audit and TDE instance parameters |
| `fabric` | 2 | RoCE/InfiniBand link state, storage network segmentation |
| `ilom` | 1 | Default service processor accounts |

<details>
<summary><b>Every control, by severity</b></summary>

<br>

| ID | Severity | Component | Control |
|---|---|---|---|
| `EXA-ILOM-001` | critical | ilom | No default service processor accounts enabled |
| `EXA-OS-004` | critical | os | No non-root accounts with UID 0 |
| `EXA-CELL-001` | high | storage-cell | ASM-scoped or DB-scoped security configured |
| `EXA-CELL-003` | high | storage-cell | Storage cell software is not end-of-support |
| `EXA-DB-001` | high | db-node | Compute node image is supported |
| `EXA-DB-003` | high | db-node | Database instance parameters enforce auditing and encryption |
| `EXA-FAB-002` | high | fabric | Storage network is not bridged to a routable network |
| `EXA-NET-001` | high | oracle-net | Native network encryption required for client traffic |
| `EXA-NET-002` | high | oracle-net | Listener does not permit remote administration |
| `EXA-OS-001` | high | os | SSH root login disabled |
| `EXA-OS-005` | high | os | Shared or empty-password accounts absent |
| `EXA-CELL-002` | medium | storage-cell | cellsrv administrative accounts use RBAC roles |
| `EXA-DB-002` | medium | db-node | Grid Infrastructure stack is healthy |
| `EXA-CELL-004` | medium | storage-cell | Cell HTTPS/REST interface restricted |
| `EXA-CELL-005` | medium | storage-cell | Cell alerting is configured to a monitored destination |
| `EXA-FAB-001` | medium | fabric | Storage fabric links are active |
| `EXA-NET-003` | medium | oracle-net | Valid-node checking limits who may connect |
| `EXA-OS-002` | medium | os | SSH password authentication disabled |
| `EXA-OS-003` | medium | os | SSH protocol 2 ciphers and MACs are modern |
| `EXA-OS-007` | medium | os | Linux audit subsystem active |
| `EXA-OS-008` | medium | os | Host packet filtering in place |
| `EXA-OS-009` | medium | os | No unexpected services listening on all interfaces |
| `EXA-CELL-006` | low | storage-cell | All grid disks online and ASM-visible |
| `EXA-OS-006` | low | os | Password ageing policy enforced |
| `EXA-OS-010` | low | os | Time synchronisation healthy |
| `EXA-OS-011` | low | os | Kernel network parameters hardened |

`EXA-CELL-003` escalates to **critical** when the image predates the 20.x line.

</details>

Each finding carries what was detected, what was expected, why it matters in Exadata-specific terms,
a concrete remediation with its change impact, and a CIS or Oracle reference.

## Windows, macOS and Linux

The same code runs on all three. Commands execute as argument vectors rather than through a shell,
console output is 7-bit ASCII with ANSI enabled through the Windows console API, and every path goes
through `pathlib`. CI proves it on real runners across Python 3.9, 3.11 and 3.13.

| Platform | Live scan | Bundle analysis | Reports | Local LLM |
|---|:--:|:--:|:--:|:--:|
| Linux — Exadata cell or compute node | full | yes | yes | yes |
| Linux / macOS — workstation | OS controls only | full | yes | yes |
| Windows | n/a | full | yes | yes |

Exadata runs Oracle Linux, so a *live* scan happens on Linux. From a Mac or Windows laptop you
analyse a captured bundle — which is how most assessment work actually gets done, since you rarely
get to install tooling on the rack itself.

## Evidence bundles

A bundle is a directory of plain text files named after the collection key:

```
exacel01-bundle/
├── cell_detail.txt      # cellcli -e list cell detail
├── cell_keys.txt        # cellcli -e list key detail
├── imageinfo.txt        # imageinfo
├── sshd_config.txt      # /etc/ssh/sshd_config
├── ilom_users.txt       # ipmitool user list 1
└── manifest.json
```

```bash
exaguard collect ./exacel01-bundle            # on each cell / compute node
exaguard scan --bundle ./exacel01-bundle      # anywhere, including Windows
```

`exaguard collect` builds one for you, but you can assemble it by hand from output someone emailed
you. Missing files make the matching controls **skipped**, never passed — a control with no evidence
is reported as not evaluated, and the briefing's coverage-gaps section names the commands that would
close it.

### Collecting without Python, and from Windows

Storage cells are appliances, and you often can't install anything on them. `collectors/` has two
scripts for that case. Both gather the same evidence keys as `exaguard collect`, and a test fails
the build if they drift apart.

| Script | Runs on | What it does |
|---|---|---|
| [`exaguard-collect.sh`](collectors/exaguard-collect.sh) | the cell or compute node (bash only) | Captures a bundle using only commands already on the rack. Read-only, `umask 077`. |
| [`Invoke-ExaGuard.ps1`](collectors/Invoke-ExaGuard.ps1) | Windows, or PowerShell 7 on macOS/Linux | Streams the collector to each host over the built-in OpenSSH client, copies the bundle back, removes it from the host, and scans it locally. |

```bash
# on the rack, no Python needed
bash exaguard-collect.sh ./exacel01-bundle
```

```powershell
# from a Windows laptop, against several cells at once (key-based ssh)
.\collectors\Invoke-ExaGuard.ps1 -Target root@exacel01, root@exacel02 -Format html
```

Or analyse bundles in a container, with nothing installed on the host:

```bash
docker build -t exaguard .
docker run --rm -v "$PWD/exacel01-bundle:/bundle:ro" -v "$PWD/out:/out" \
    exaguard scan --bundle /bundle -f html -o /out/report.html
```

> [!CAUTION]
> Bundles and reports contain real hostnames, management IP addresses, account names and the
> specific controls that are not met. Treat them like a penetration test report. `.gitignore`
> excludes `bundles/`, `evidence/` and `reports/` for exactly this reason.

## Reports and exit codes

```bash
exaguard scan --demo -f console                  # coloured terminal summary (default)
exaguard scan --demo -f html  -o report.html     # one self-contained file, no JS, no fonts
exaguard scan --demo -f md    -o report.md
exaguard scan --demo -f json  -o report.json
exaguard scan --demo -f sarif -o report.sarif    # GitHub code scanning / SIEM import
```

| Code | Meaning |
|:--:|---|
| `0` | no finding at or above `--fail-on` (default `high`) |
| `1` | at least one finding at or above the threshold |
| `2` | usage error |
| `3` | interrupted |

So it drops into a pipeline without a wrapper script:

```bash
exaguard scan --bundle ./bundle --fail-on critical -f sarif -o exaguard.sarif
```

SARIF results carry stable per-finding fingerprints, so code scanning tracks a finding across runs
instead of re-raising it.

## Scoring

```
score = 100 × (1 − weighted_penalty ÷ worst_case_for_controls_actually_run)
```

| critical | high | medium | low |
|:--:|:--:|:--:|:--:|
| 40 | 20 | 8 | 3 |

A warning costs half of a failure. Only controls that actually ran are counted, so a laptop that
skips every cell control does not get a misleadingly bad grade — it gets a short coverage-gaps list
instead.

## Development

```bash
python -m unittest discover -s tests -v    # 97 tests, no dependencies
ruff check .
```

The suite runs every control against four bundles: the insecure demo rack (asserting specific
controls fail), a fully hardened rack (asserting a clean 100), an empty bundle (asserting everything
skips rather than false-positives), and a bundle of binary garbage (asserting no check crashes). The
LLM layer is tested against a mock Ollama server covering the healthy, HTTP-500 and
truncated-response paths.

<details>
<summary><b>Adding a control</b></summary>

<br>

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

Return `None` for "not applicable on this host", or a list to emit several findings. A raised
exception is captured as an `error` finding and does not stop the run — but add a test to
`tests/test_checks.py` for the good and bad cases either way. See [docs/CONTROLS.md](docs/CONTROLS.md).

</details>

## Limitations

Worth being straight about these.

- **Read-only.** ExaGuard reports; it never changes a setting. Remediations are text for you to
  review, not scripts to run. Several of them — ASM-scoped security especially — will take grid
  disks offline if applied carelessly.
- **No live database interrogation.** Instance parameters are read from a parameter file, not from
  `V$PARAMETER` over SQL*Net, so the tool never needs database credentials. The trade-off is that a
  value set dynamically in memory can differ from the file.
- **Version heuristics age.** The image-currency controls treat releases below 23.x as unsupported.
  Oracle Doc ID 888828.1 is the authoritative list and is updated more often than this repository.
- **Not a vulnerability scanner.** It checks configuration against a baseline. It does not
  fingerprint CVEs or send a single packet to anything.
- **Not a compliance certification.** The CIS and Oracle references point at the relevant guidance;
  a passing score is not an audit result.
- **Validated against synthetic cell output.** The parsers are tested hard, but the first run
  against real hardware is where format surprises show up.

## License

MIT — see [LICENSE](LICENSE).

<div align="center">
<br>
<sub>Built by <a href="https://github.com/Mangesh-Bhattacharya">Mangesh Bhattacharya</a></sub>
</div>
