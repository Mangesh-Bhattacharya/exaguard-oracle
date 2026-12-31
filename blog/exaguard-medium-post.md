# Your Exadata Rack Is Not a Linux Box: Introducing ExaGuard, a Free Local Security Assessment Tool

*An open source, zero-dependency scanner that checks the parts of Oracle Exadata that generic benchmarks never see, then uses a model running on your own machine to tell you what to fix first.*

![ExaGuard project site hero showing a score of 15 out of 100, grade F](images/01-site-hero.png)
*The ExaGuard project site, rendered from a real `exaguard scan --demo` run.*

---

## What this project is about

ExaGuard is a command line security assessment tool for Oracle Exadata. It runs **26 deterministic security controls** against the pieces of a rack that make Exadata what it is: the storage cells, the compute nodes, the RoCE fabric, Oracle Net, and the ILOM service processors.

Every control returns a plain verdict (pass, fail, warn, or skipped) along with what was detected, what was expected, why it matters on Exadata specifically, and a concrete remediation with its change impact. The results roll up into a score out of 100 and a letter grade.

Then comes the part that makes it a little different. ExaGuard hands the finding list to a **free, local language model** (through Ollama or any OpenAI-compatible local server) and asks it to do one narrow job: group the findings by root cause and put the repairs in a sensible order. If no model is installed, a built-in rule-based analyser produces the same style of briefing, so the tool still works on an air-gapped admin host.

Here is what a run looks like against the bundled demo rack:

![Terminal output of exaguard scan with score 15 out of 100 and two critical findings](images/07-terminal-scan.png)
*Real output from `exaguard scan --demo --verbose`. Each finding explains itself.*

Three design rules shape everything else:

1. **Nothing leaves the machine.** No API key, no account, no cloud service.
2. **Findings come only from the checks.** The model explains and sequences. It never creates, removes, or re-rates a finding, and it cannot change the score. A test in the suite asserts exactly that.
3. **It is read-only.** ExaGuard reports. It never changes a setting. Remediations are text for a human to review.

---

## Why this project matters to the industry

Exadata is usually audited as if it were a Linux server with a database on it. It is not.

The storage cells run their own software stack, with their own role-based access control and their own access model. The ILOM service processor sits *beneath* the operating system, on a separate processor and a separate network. The cell image bundles the kernel, firmware, and cell software into one versioned unit. A generic CIS Linux scan is blind to all of this, and some of the highest-impact weaknesses on a rack live exactly there.

![Three Exadata weaknesses a Linux benchmark cannot see](images/02-site-blindspots.png)
*Three weaknesses a generic OS scan reports as clean.*

| Control | What ExaGuard finds | What an OS level scan sees |
|---|---|---|
| `EXA-CELL-001` | No ASM-scoped security key, so any ASM instance that can reach the storage network can open any grid disk. One compromised cluster can read another tenant's datafiles without consulting a single database privilege. | A healthy Oracle Linux host with current packages. |
| `EXA-ILOM-001` | Factory accounts live on the service processor, below the OS, with virtual media, power control, and console access. | Nothing. ILOM is a separate processor on a separate network. |
| `EXA-CELL-003` | An end-of-support cell image. | Package versions, which the image upgrades independently. |

Exadata racks typically hold an organisation's most valuable and most regulated data, and they are consolidated, so one weak control can expose several tenants at once. Yet the tooling for assessing them is either generic, which misses the platform specific risks, or locked inside a commercial engagement.

ExaGuard also takes a stance that matters for regulated environments. A tool that ships your configuration to a cloud API in order to analyse it is a non-starter on a production database rack. Because the whole pipeline runs locally, and because the default is to send the model only check IDs, titles, statuses, and short detected and expected strings (never `sshd_config`, `/etc/passwd`, cell keys, hostnames, or `listener.ora`), the assessment can run where the data lives.

Finally, it is honest about being a baseline checker. It is not a vulnerability scanner and not a compliance certificate. A passing score is not an audit result, and the README says so.

---

## Who can use this project

- **Exadata DBAs and platform engineers** who want a fast, repeatable hardening check after patching or before a go-live.
- **Security and audit teams** who need to assess a rack but rarely get to install tooling on it. Because ExaGuard analyses a captured evidence bundle anywhere, including a Windows or macOS laptop, you can score a rack without touching it.
- **Consultants and assessors** who want consistent, explainable findings with Exadata specific rationale instead of a generic checklist.
- **DevSecOps and CI pipelines.** Exit codes follow a `--fail-on` threshold, and SARIF output carries stable per-finding fingerprints, so GitHub code scanning or a SIEM can track a finding across runs.
- **Anyone in an air-gapped or locked-down environment.** The tool uses only the Python standard library, so it can be dropped onto an admin host with no package installation.

It runs on Linux, macOS, and Windows. A *live* scan happens on Linux, since that is what Exadata runs. From a laptop you analyse a bundle.

---

## How the project was built

### A strict split between facts and prose

The core architectural decision is the separation shown below. Everything on the top row is deterministic. The advisor sits beside it, consumes the findings, and can only add commentary.

![Architecture diagram: collect, 26 checks, findings, report, exit code, with an optional local advisor](images/08-architecture.png)
*Two runs on the same evidence always produce the same score.*

### Zero runtime dependencies

`pyproject.toml` declares an empty dependency list on purpose. The tool supports Python 3.9 and newer, and runs entirely on the standard library. Commands execute as argument vectors rather than through a shell, console output is kept to 7-bit ASCII with ANSI enabled through the Windows console API, and every path goes through `pathlib`.

### A small registry of controls

Each control is a decorated function. The decorator registers it with an ID, title, component, severity, the evidence it requires, references, and tags:

```python
@check("EXA-OS-012", "Short control title", "os", Severity.MEDIUM,
       requires=("sshd_config",),
       references=("CIS Oracle Linux 7 x.y.z",),
       tags=("ssh",))
def my_control(col, host, chk):
    value = directive(col.text("sshd_config"), "MaxAuthTries", "6")
    ok = value.isdigit() and int(value) <= 4
    return mk(chk, Status.PASS if ok else Status.FAIL,
              detected=value, expected="4 or fewer",
              rationale="Why it matters on Exadata specifically.",
              remediation="The exact change, and what it might break.")
```

Returning `None` means "not applicable". A raised exception is captured as an `error` finding and does not stop the run. If evidence is missing, the control is **skipped, never passed**, so an unprivileged or partial run produces an honest partial result instead of a falsely clean one.

### Scoring you can argue with

```
score = 100 x (1 - weighted_penalty / worst_case_for_controls_actually_run)
```

Critical, high, medium, and low findings carry weights of 40, 20, 8, and 3. A warning costs half of a failure. Only controls that actually ran count toward the worst case, so a laptop that skips every cell control does not receive a misleadingly bad grade.

### The local advisor

The advisor layer supports Ollama, any OpenAI-compatible endpoint (llama.cpp, LM Studio, vLLM, Jan, GPT4All), and a rule-based `heuristic` fallback. If the model is unreachable, slow, or returns truncated output, ExaGuard falls back to the rule-based analyser and the report says so. A 3B parameter model is enough, because it is sequencing and explaining a structured list rather than discovering vulnerabilities.

![Site section explaining that the model explains findings but never makes them](images/03-site-advisor.png)

### Tested harder than a typical admin script

The suite has **89 tests and no dependencies**. Every control runs against four bundles: the insecure demo rack (asserting specific controls fail), a fully hardened rack (asserting a clean 100), an empty bundle (asserting everything skips instead of producing false positives), and a bundle of binary garbage (asserting no check crashes). The LLM layer is tested against a mock Ollama server covering the healthy, HTTP 500, and truncated-response paths. CI runs on real runners across Python 3.9, 3.11, and 3.13, and linting uses `ruff`.

### Reports that go somewhere

One scan can produce a coloured console summary, a single self-contained HTML file (no JavaScript, no fonts), Markdown, JSON, or SARIF.

![Dark themed HTML report with score tiles and an advisor briefing](images/06-html-report.png)
*The HTML report, with the advisor's remediation order.*

---

## Installation steps

**Requirements:** Python 3.9 or newer. No third-party packages.

### 1. Clone the repository and install

```bash
git clone https://github.com/Mangesh-Bhattacharya/exaguard-oracle.git
cd exaguard-oracle
pip install -e .
```

### 2. Check what your host can assess

```bash
exaguard doctor
```

This reports your platform, which Exadata and Oracle tools are on the `PATH`, and which local AI runtimes are reachable.

### 3. Run the demo

```bash
exaguard scan --demo --verbose
```

The demo ships a synthetic two-cell rack inside the package. It deliberately mixes met and unmet controls, so you can exercise the whole pipeline before pointing it at anything real. No Oracle software is required.

### 4. (Optional) Turn on the local model advisor

```bash
ollama pull qwen2.5:3b-instruct
exaguard scan --demo
```

ExaGuard detects the runtime on its own. Skip this step and the rule-based analyser is used instead.

### 5. Assess a real rack

On each storage cell or compute node, collect an evidence bundle, then analyse it anywhere:

```bash
exaguard collect ./exacel01-bundle
exaguard scan --bundle ./exacel01-bundle
```

Treat bundles and reports like a penetration test report. They contain hostnames, management IPs, account names, and the controls that are not met. The repository's `.gitignore` already excludes `bundles/`, `evidence/`, and `reports/`.

### 6. Produce a report or gate a pipeline

```bash
exaguard scan --demo -f html -o report.html
exaguard scan --bundle ./bundle --fail-on critical -f sarif -o exaguard.sarif
```

Exit code `0` means nothing at or above the threshold, `1` means at least one finding did, `2` is a usage error, and `3` means the run was interrupted.

### 7. Run the tests (if you want to contribute)

```bash
python -m unittest discover -s tests -v
ruff check .
```

---

## Limitations worth knowing

- It is **read-only**, and several remediations (ASM-scoped security in particular) can take grid disks offline if applied carelessly.
- It does **not query the live database**. Parameters come from a parameter file, so a value set dynamically in memory can differ.
- Image-currency checks are version heuristics. Oracle Doc ID 888828.1 remains the authoritative list.
- The parsers are validated against synthetic cell output. The first run on real hardware is where format surprises show up, so feedback and issues are very welcome.

## Try it

- **Live demo:** https://mangesh-bhattacharya.github.io/exaguard-oracle/
- **Source code:** https://github.com/Mangesh-Bhattacharya/exaguard-oracle
- **License:** MIT

If you run Exadata, run the demo, then run it against a bundle from a non-production rack and open an issue with what you find. A star on the repository helps others discover it.

![The install section of the ExaGuard project site](images/05-site-install.png)
