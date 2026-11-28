"""Prompt construction.

Two rules shape everything here:

1. The model is an *advisor*, never an oracle. Findings are produced by
   deterministic checks; the model only explains, prioritises and groups them.
   That keeps the tool's output reproducible and auditable.
2. Raw evidence stays local by default. Only check IDs, titles, statuses and
   the short detected/expected values are sent to the model unless the user
   explicitly opts in with --ai-include-evidence.
"""
from __future__ import annotations

from typing import List

SYSTEM_PROMPT = (
    "You are a senior Oracle Exadata security consultant reviewing the output of an "
    "automated assessment. You are precise and conservative: you never invent findings, "
    "never claim something was verified when it was only skipped, and you flag when the "
    "evidence is too thin to conclude anything. Write for a DBA or platform engineer who "
    "has to justify the work to a change board. No emoji. No marketing language."
)

TRIAGE_INSTRUCTION = """\
Below is a machine-generated Exadata security assessment.

Write a briefing with exactly these sections:

RISK SUMMARY
Two to four sentences on the overall security posture of this rack. Name the single
most consequential weakness and say concretely what an attacker gains from it.

REMEDIATION ORDER
A numbered list of at most six items, highest risk first. For each: the check ID(s),
the action in one sentence, and whether it needs an outage or a maintenance window.
Group findings that share a root cause into one item.

COVERAGE GAPS
Which parts of the rack this assessment could NOT evaluate, based on the skipped
checks, and what evidence would be needed to close each gap. If nothing was skipped,
say so in one line.

Rules: only discuss findings that appear below. Do not restate a finding's remediation
text verbatim - add the sequencing and dependency judgement that the static text cannot.
If a finding is SKIPPED, it was not evaluated; never describe it as passing or failing.
"""

EXPLAIN_INSTRUCTION = """\
Explain the single finding below to an engineer who will have to fix it.

Cover, in short paragraphs with no headings:
- what the misconfiguration actually allows, in Exadata-specific terms
- the realistic attack path, naming the components involved
- what to verify before changing it, and what could break if the change is wrong

Be concrete about Exadata architecture (cellsrv, grid disks, ASM, the storage fabric,
ILOM) where it is relevant. Do not speculate beyond the evidence shown.
"""


def _finding_line(f, include_evidence: bool = False) -> str:
    bits = [f"[{f.check_id}] {f.status.value.upper()} / {f.severity.value} / {f.component}",
            f"  title: {f.title}"]
    if f.detected_value:
        bits.append(f"  detected: {f.detected_value}")
    if f.expected_value:
        bits.append(f"  expected: {f.expected_value}")
    if f.references:
        bits.append(f"  refs: {'; '.join(f.references)}")
    if include_evidence:
        for ev in f.evidence:
            if ev and ev.content.strip():
                snippet = ev.content.strip()[:900]
                bits.append(f"  evidence ({ev.source}):\n{snippet}")
    return "\n".join(bits)


def build_triage_prompt(assessment, include_evidence: bool = False,
                        max_findings: int = 40) -> str:
    host = assessment.host
    header = (
        f"Host role: {host.get('role', 'unknown')}\n"
        f"OS: {host.get('os_name')} {host.get('os_release')}\n"
        f"Collection mode: {assessment.mode}\n"
        f"Score: {assessment.score}/100 (grade {assessment.grade})\n"
        f"Status counts: {assessment.counts}\n"
        f"Severity counts (failures and warnings only): {assessment.severity_counts}\n"
    )
    relevant = [f for f in assessment.findings if f.counts_against_score]
    relevant.sort(key=lambda f: f.severity.rank)
    skipped = [f for f in assessment.findings if f.status.value == "skipped"]

    body: List[str] = ["=== FINDINGS REQUIRING ACTION ==="]
    if relevant:
        for f in relevant[:max_findings]:
            body.append(_finding_line(f, include_evidence))
    else:
        body.append("(none)")

    body.append("\n=== NOT EVALUATED (no evidence available) ===")
    if skipped:
        for f in skipped:
            body.append(f"[{f.check_id}] {f.title} - {f.detected_value or 'no evidence'}")
    else:
        body.append("(none)")

    return f"{TRIAGE_INSTRUCTION}\n{header}\n" + "\n".join(body)


def build_explain_prompt(finding, include_evidence: bool = True) -> str:
    return f"{EXPLAIN_INSTRUCTION}\n{_finding_line(finding, include_evidence)}"
