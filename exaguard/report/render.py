"""Output renderers: console, markdown, html, json, sarif.

The console renderer sticks to 7-bit ASCII and enables ANSI on Windows through
the console API, so output is identical and legible in cmd.exe, PowerShell,
Terminal.app and any Linux terminal. No emoji anywhere - some Windows code
pages cannot encode them and the traceback is worse than the missing colour.
"""
from __future__ import annotations

import html as _html
import json
import os
import re
import sys
from typing import List

from ..core.model import Assessment, Status

# ----------------------------------------------------------------------
# colour handling
# ----------------------------------------------------------------------
_RESET = "\033[0m"
_COLOURS = {
    "critical": "\033[1;37;41m",
    "high": "\033[1;31m",
    "medium": "\033[1;33m",
    "low": "\033[0;36m",
    "info": "\033[0;37m",
    "pass": "\033[0;32m",
    "fail": "\033[1;31m",
    "warn": "\033[1;33m",
    "skipped": "\033[0;90m",
    "error": "\033[1;35m",
    "bold": "\033[1m",
    "dim": "\033[2m",
}


def _enable_ansi() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if not sys.stdout.isatty():
        return False
    if not sys.platform.startswith("win"):
        return True
    try:  # Windows 10+ virtual terminal processing
        import ctypes
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:
        return False


_USE_COLOUR = _enable_ansi()


def _c(text: str, key: str) -> str:
    if not _USE_COLOUR:
        return text
    return f"{_COLOURS.get(key, '')}{text}{_RESET}"


def _rule(char: str = "-", width: int = 76) -> str:
    return char * width



# ----------------------------------------------------------------------
# untrusted-text handling
# ----------------------------------------------------------------------
# Hostnames, detected values and advisor text derive from collected evidence
# or a local model, so a crafted value must not be able to drive the
# terminal (ANSI/OSC escapes, carriage-return overwrites) or break out of
# the Markdown structure (code fences, tables, raw HTML). The HTML renderer
# already escapes everything; console and Markdown get the same treatment.
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def _clean(text) -> str:
    """Strip terminal control characters, keeping newlines and tabs."""
    return _CONTROL_RE.sub("", str(text))


def _clean_line(text) -> str:
    """_clean for single-line fields: newlines/tabs collapse to a space."""
    return " ".join(_clean(text).split())


def _md(text) -> str:
    """Escape a single-line value for inline Markdown / table cells."""
    out = _clean_line(text)
    for ch in ("\\", "`", "|", "<", ">", "[", "]"):
        out = out.replace(ch, "\\" + ch)
    return out


def _md_block(text) -> str:
    """Escape raw HTML in a multi-line Markdown block, keeping formatting."""
    return _clean(text).replace("<", "\\<").replace(">", "\\>")


def _fence(text: str) -> str:
    """A code fence longer than any backtick run inside the text."""
    longest = max((len(m.group()) for m in re.finditer(r"`+", text)), default=0)
    return "`" * max(3, longest + 1)

# ----------------------------------------------------------------------
def render_console(a: Assessment, verbose: bool = False, show_pass: bool = False) -> str:
    out: List[str] = []
    host = a.host
    out.append(_rule("="))
    out.append(_c(f" ExaGuard {a.tool_version} - Oracle Exadata security assessment", "bold"))
    out.append(_rule("="))
    out.append(f" Host        : {_clean_line(host.get('hostname'))} ({_clean_line(host.get('role'))})")
    out.append(f" Platform    : {_clean_line(host.get('os_name'))} {_clean_line(host.get('os_release'))} / {_clean_line(host.get('machine'))}")
    out.append(f" Mode        : {_clean_line(a.mode)}    Profile: {_clean_line(a.profile)}")
    out.append(f" AI advisor  : {_clean_line(a.ai_backend)}")
    out.append(f" Started     : {_clean_line(a.started_at)}")
    out.append("")

    grade_key = "pass" if a.score >= 80 else "warn" if a.score >= 60 else "fail"
    out.append(" " + _c(f"SCORE {a.score}/100   GRADE {a.grade}", grade_key))
    sc = a.severity_counts
    out.append("  open findings: "
               + "  ".join(_c(f"{k}={sc[k]}", k) for k in ("critical", "high", "medium", "low")))
    cn = a.counts
    out.append(f"  checks: {cn['pass']} pass, {cn['fail']} fail, {cn['warn']} warn, "
               f"{cn['skipped']} skipped, {cn['error']} error")
    out.append("")

    shown = [f for f in a.findings
             if f.counts_against_score or f.status is Status.ERROR
             or (show_pass and f.status is Status.PASS)]
    shown.sort(key=lambda f: (f.severity.rank, f.check_id))

    if shown:
        out.append(_c(" FINDINGS", "bold"))
        out.append(_rule())
    for f in shown:
        tag = _c(f"[{f.status.value.upper():<5}]", f.status.value)
        sev = _c(f"{f.severity.value.upper():<8}", f.severity.value)
        out.append(f" {tag} {sev} {_clean_line(f.check_id)}  {_clean_line(f.title)}")
        if f.detected_value:
            out.append(f"         found    : {_clean_line(f.detected_value)}")
        if f.expected_value and f.status is not Status.PASS:
            out.append(f"         expected : {_clean_line(f.expected_value)}")
        if verbose:
            if f.rationale:
                out.append(f"         why      : {_wrap(f.rationale, 9)}")
            if f.remediation:
                out.append(f"         fix      : {_wrap(f.remediation, 9)}")
            if f.references:
                out.append(f"         refs     : {'; '.join(f.references)}")
            if f.ai_analysis:
                out.append(f"         analysis : {_wrap(f.ai_analysis, 9)}")
        out.append("")

    skipped = a.by_status(Status.SKIPPED)
    if skipped:
        out.append(_c(f" NOT EVALUATED ({len(skipped)})", "dim"))
        out.append(_rule())
        for f in skipped:
            out.append(_c(f"  {f.check_id}  {f.title}", "skipped"))
        out.append("")

    if a.ai_summary:
        out.append(_rule("="))
        out.append(_c(f" ADVISOR BRIEFING  ({a.ai_backend})", "bold"))
        out.append(_rule("="))
        for line in _clean(a.ai_summary).splitlines():
            out.append(" " + line if line.strip() else "")
        out.append("")

    if a.errors:
        out.append(_c(f" TOOL ERRORS ({len(a.errors)})", "error"))
        for e in a.errors:
            out.append(f"  {_clean_line(e)}")
        out.append("")

    out.append(_rule("="))
    return "\n".join(out)


def _wrap(text: str, indent: int, width: int = 66) -> str:
    import textwrap
    pad = " " * (indent + 11)
    lines = textwrap.wrap(" ".join(text.split()), width=width)
    if not lines:
        return ""
    return ("\n" + pad).join(lines)


# ----------------------------------------------------------------------
def render_markdown(a: Assessment) -> str:
    out = [f"# ExaGuard assessment - {_md(a.host.get('hostname'))}", "",
           "| | |", "|---|---|",
           f"| Host role | {_md(a.host.get('role'))} |",
           f"| Platform | {_md(a.host.get('os_name'))} {_md(a.host.get('os_release'))} |",
           f"| Collection mode | {_md(a.mode)} |",
           f"| AI advisor | {_md(a.ai_backend)} |",
           f"| Score | **{a.score}/100** (grade {a.grade}) |",
           f"| Started | {_md(a.started_at)} |", ""]

    sc = a.severity_counts
    out += ["## Open findings by severity", "",
            "| Critical | High | Medium | Low |", "|---|---|---|---|",
            f"| {sc['critical']} | {sc['high']} | {sc['medium']} | {sc['low']} |", ""]

    if a.ai_summary:
        summary = _clean(a.ai_summary)
        fence = _fence(summary)
        out += ["## Advisor briefing", "", f"_Produced by: {_md(a.ai_backend)}_", "",
                fence, summary, fence, ""]

    out += ["## Findings", ""]
    actionable = sorted((f for f in a.findings if f.counts_against_score),
                        key=lambda f: (f.severity.rank, f.check_id))
    if not actionable:
        out += ["No control failures among the checks that could be evaluated.", ""]
    for f in actionable:
        out += [f"### {_md(f.check_id)} - {_md(f.title)}", "",
                f"- **Status:** {f.status.value} | **Severity:** {f.severity.value} "
                f"| **Component:** {_md(f.component)}"]
        if f.detected_value:
            out.append(f"- **Detected:** `{_md(f.detected_value)}`")
        if f.expected_value:
            out.append(f"- **Expected:** `{_md(f.expected_value)}`")
        if f.references:
            out.append(f"- **References:** {'; '.join(_md(r) for r in f.references)}")
        out += ["", f"**Why it matters.** {_md_block(f.rationale)}", "",
                f"**Remediation.** {_md_block(f.remediation)}", ""]
        if f.ai_analysis:
            out += ["<details><summary>Advisor analysis</summary>", "",
                    _md_block(f.ai_analysis), "", "</details>", ""]

    skipped = a.by_status(Status.SKIPPED)
    if skipped:
        out += ["## Not evaluated", "",
                "These controls had no evidence on this host, so they are neither passed nor failed.",
                ""]
        for f in skipped:
            out.append(f"- `{_md(f.check_id)}` {_md(f.title)}")
        out.append("")

    passed = a.by_status(Status.PASS)
    if passed:
        out += ["## Controls met", ""]
        for f in passed:
            out.append(f"- `{_md(f.check_id)}` {_md(f.title)}")
        out.append("")
    return "\n".join(out)


# ----------------------------------------------------------------------
_HTML_CSS = """
:root{--bg:#0f1419;--card:#161b22;--fg:#e6edf3;--muted:#8b949e;--line:#30363d;
--crit:#f85149;--high:#ff7b72;--med:#d29922;--low:#58a6ff;--ok:#3fb950}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
.wrap{max-width:1000px;margin:0 auto;padding:32px 20px 80px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:36px 0 12px;
padding-bottom:8px;border-bottom:1px solid var(--line)}
.sub{color:var(--muted);font-size:13px;margin-bottom:28px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px;margin:20px 0}
.tile{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px}
.tile .n{font-size:26px;font-weight:600;line-height:1.1}
.tile .l{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.06em;margin-top:4px}
.score .n{font-size:38px}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.06em}
code{background:#21262d;padding:1px 5px;border-radius:4px;font-size:12.5px;
font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.pill{display:inline-block;padding:1px 8px;border-radius:10px;font-size:11px;font-weight:600;
text-transform:uppercase;letter-spacing:.04em}
.critical{background:rgba(248,81,73,.16);color:var(--crit)}
.high{background:rgba(255,123,114,.14);color:var(--high)}
.medium{background:rgba(210,153,34,.15);color:var(--med)}
.low{background:rgba(88,166,255,.14);color:var(--low)}
.info,.skipped{background:rgba(139,148,158,.14);color:var(--muted)}
.pass{background:rgba(63,185,80,.15);color:var(--ok)}
.finding{background:var(--card);border:1px solid var(--line);border-left-width:3px;
border-radius:8px;padding:16px;margin-bottom:14px}
.finding.critical{border-left-color:var(--crit)}.finding.high{border-left-color:var(--high)}
.finding.medium{border-left-color:var(--med)}.finding.low{border-left-color:var(--low)}
.finding h3{margin:0 0 10px;font-size:15.5px}
.kv{color:var(--muted);font-size:13px;margin:3px 0}
.block{margin-top:12px}.block b{font-size:12px;text-transform:uppercase;
letter-spacing:.05em;color:var(--muted);display:block;margin-bottom:3px}
pre{background:#0d1117;border:1px solid var(--line);border-radius:8px;padding:16px;
overflow-x:auto;font-size:13px;white-space:pre-wrap;font-family:ui-monospace,Menlo,Consolas,monospace}
.muted{color:var(--muted)}
@media print{body{background:#fff;color:#000}.finding,.tile{border-color:#ccc;background:#fff}
pre{background:#f6f8fa;color:#000}}
"""


def render_html(a: Assessment) -> str:
    e = _html.escape
    sc = a.severity_counts
    cn = a.counts
    score_class = "pass" if a.score >= 80 else "medium" if a.score >= 60 else "critical"

    parts = [
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        f"<title>ExaGuard - {e(str(a.host.get('hostname')))}</title>",
        f"<style>{_HTML_CSS}</style></head><body><div class='wrap'>",
        "<h1>Exadata security assessment</h1>",
        f"<div class='sub'>{e(str(a.host.get('hostname')))} &middot; "
        f"{e(str(a.host.get('role')))} &middot; {e(str(a.host.get('os_name')))} "
        f"{e(str(a.host.get('os_release')))} &middot; mode: {e(a.mode)} &middot; "
        f"advisor: {e(a.ai_backend)} &middot; {e(a.started_at)}</div>",
        "<div class='grid'>",
        f"<div class='tile score'><div class='n {score_class}'>{a.score}</div>"
        f"<div class='l'>score / 100 (grade {a.grade})</div></div>",
        f"<div class='tile'><div class='n critical'>{sc['critical']}</div><div class='l'>critical</div></div>",
        f"<div class='tile'><div class='n high'>{sc['high']}</div><div class='l'>high</div></div>",
        f"<div class='tile'><div class='n medium'>{sc['medium']}</div><div class='l'>medium</div></div>",
        f"<div class='tile'><div class='n low'>{sc['low']}</div><div class='l'>low</div></div>",
        f"<div class='tile'><div class='n pass'>{cn['pass']}</div><div class='l'>controls met</div></div>",
        f"<div class='tile'><div class='n muted'>{cn['skipped']}</div><div class='l'>not evaluated</div></div>",
        "</div>",
    ]

    if a.ai_summary:
        parts += ["<h2>Advisor briefing</h2>",
                  f"<p class='muted'>Produced by {e(a.ai_backend)}. The briefing explains and "
                  "sequences the findings below; it does not create them.</p>",
                  f"<pre>{e(a.ai_summary)}</pre>"]

    actionable = sorted((f for f in a.findings if f.counts_against_score),
                        key=lambda f: (f.severity.rank, f.check_id))
    parts.append(f"<h2>Findings requiring action ({len(actionable)})</h2>")
    if not actionable:
        parts.append("<p class='muted'>No control failures among the checks that could be "
                     "evaluated on this host.</p>")
    for f in actionable:
        parts += [
            f"<div class='finding {f.severity.value}'>",
            f"<h3><span class='pill {f.severity.value}'>{f.severity.value}</span> "
            f"<span class='pill {f.status.value}'>{f.status.value}</span> "
            f"{e(f.check_id)} &mdash; {e(f.title)}</h3>",
            f"<div class='kv'>component: {e(f.component)}</div>",
        ]
        if f.detected_value:
            parts.append(f"<div class='kv'>detected: <code>{e(str(f.detected_value))}</code></div>")
        if f.expected_value:
            parts.append(f"<div class='kv'>expected: <code>{e(str(f.expected_value))}</code></div>")
        if f.references:
            parts.append(f"<div class='kv'>references: {e('; '.join(f.references))}</div>")
        if f.rationale:
            parts.append(f"<div class='block'><b>Why it matters</b>{e(f.rationale)}</div>")
        if f.remediation:
            parts.append(f"<div class='block'><b>Remediation</b>{e(f.remediation)}</div>")
        if f.ai_analysis:
            parts.append(f"<div class='block'><b>Advisor analysis</b>{e(f.ai_analysis)}</div>")
        parts.append("</div>")

    passed = a.by_status(Status.PASS)
    if passed:
        parts += [f"<h2>Controls met ({len(passed)})</h2><table>",
                  "<tr><th>ID</th><th>Control</th><th>Detected</th></tr>"]
        for f in passed:
            parts.append(f"<tr><td><code>{e(f.check_id)}</code></td><td>{e(f.title)}</td>"
                         f"<td class='muted'>{e(str(f.detected_value or ''))}</td></tr>")
        parts.append("</table>")

    skipped = a.by_status(Status.SKIPPED)
    if skipped:
        parts += [f"<h2>Not evaluated ({len(skipped)})</h2>",
                  "<p class='muted'>No evidence was available for these controls, so they are "
                  "neither passed nor failed. Collect the missing evidence and re-run with "
                  "<code>--bundle</code>.</p><table>",
                  "<tr><th>ID</th><th>Control</th><th>Missing</th></tr>"]
        for f in skipped:
            parts.append(f"<tr><td><code>{e(f.check_id)}</code></td><td>{e(f.title)}</td>"
                         f"<td class='muted'>{e(str(f.detected_value or ''))}</td></tr>")
        parts.append("</table>")

    parts.append(f"<h2>About this report</h2><p class='muted'>Generated by ExaGuard "
                 f"{e(a.tool_version)}. Findings come from deterministic checks against collected "
                 "evidence; the local language model only explains and sequences them. Verify every "
                 "remediation against your own change process before applying it to a production "
                 "rack.</p>")
    parts.append("</div></body></html>")
    return "\n".join(parts)


# ----------------------------------------------------------------------
_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning",
                "low": "note", "info": "note"}


def render_sarif(a: Assessment) -> str:
    """SARIF 2.1.0, so results can be imported by GitHub code scanning or a SIEM."""
    rules, results = [], []
    seen = set()
    for f in a.findings:
        if f.check_id not in seen:
            seen.add(f.check_id)
            rules.append({
                "id": f.check_id,
                "name": f.check_id.replace("-", ""),
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.rationale or f.description or f.title},
                "help": {"text": f.remediation or ""},
                "properties": {"security-severity": {"critical": "9.5", "high": "7.5",
                                                     "medium": "5.0", "low": "3.0",
                                                     "info": "1.0"}[f.severity.value],
                               "tags": ["security", "exadata", f.component] + list(f.tags)},
            })
        if not f.counts_against_score:
            continue
        results.append({
            "ruleId": f.check_id,
            "level": _SARIF_LEVEL[f.severity.value],
            "message": {"text": f"{f.title}. Detected: {f.detected_value}. "
                                f"Expected: {f.expected_value}."},
            "partialFingerprints": {"exaguard/v1": f.fingerprint},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f"exadata://{a.host.get('hostname')}/{f.component}"}}}],
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "ExaGuard", "version": a.tool_version,
                                "informationUri": "https://github.com/Mangesh-Bhattacharya/exaguard-oracle",
                                "rules": rules}},
            "results": results,
            "invocations": [{"executionSuccessful": not a.errors,
                             "startTimeUtc": a.started_at, "endTimeUtc": a.finished_at}],
        }],
    }
    return json.dumps(doc, indent=2)


# ----------------------------------------------------------------------
def render(a: Assessment, fmt: str = "console", **kw) -> str:
    fmt = fmt.lower()
    if fmt in ("console", "text", "txt"):
        return render_console(a, verbose=kw.get("verbose", False),
                             show_pass=kw.get("show_pass", False))
    if fmt in ("md", "markdown"):
        return render_markdown(a)
    if fmt == "html":
        return render_html(a)
    if fmt == "json":
        return a.to_json()
    if fmt == "sarif":
        return render_sarif(a)
    raise ValueError(f"unknown output format: {fmt}")
