"""The advisor: turns a finding set into a human briefing."""
from __future__ import annotations

from typing import List, Optional

from ..core.model import Assessment, Finding
from . import heuristic, prompts
from .backends import Backend, HeuristicBackend, available_backends, discover  # noqa: F401


class AIAdvisor:
    """Wraps whichever local model is present, with a rule-based floor.

    The advisor never changes a finding's status or severity. If the model is
    unreachable or returns nothing usable, the deterministic analyser answers
    instead, so a run always produces a briefing.
    """

    def __init__(self, prefer: Optional[str] = None, model: Optional[str] = None,
                 url: Optional[str] = None, include_evidence: bool = False,
                 enabled: bool = True, timeout: int = 300):
        self.include_evidence = include_evidence
        self.enabled = enabled
        self.discovery_log: List[str] = []
        if not enabled:
            self.backend: Backend = HeuristicBackend()
            self.discovery_log.append("AI advisor disabled by flag; using heuristic analyser")
        else:
            self.backend, self.discovery_log = discover(prefer=prefer, model=model, url=url)
        if timeout and hasattr(self.backend, "timeout"):
            self.backend.timeout = timeout

    @property
    def name(self) -> str:
        return self.backend.describe()

    @property
    def is_model_backed(self) -> bool:
        return not isinstance(self.backend, HeuristicBackend)

    # ------------------------------------------------------------------
    def summarise(self, assessment: Assessment) -> str:
        baseline = heuristic.analyse(assessment)
        if not self.is_model_backed:
            return baseline
        prompt = prompts.build_triage_prompt(assessment, self.include_evidence)
        try:
            text = self.backend.generate(prompts.SYSTEM_PROMPT, prompt)
        except Exception as exc:
            return (baseline + "\n\n[note] The local model at "
                    f"{self.backend.describe()} could not be reached ({exc.__class__.__name__}: "
                    f"{exc}); the rule-based analysis above was used instead.")
        if not text or len(text.strip()) < 80:
            return baseline + "\n\n[note] The local model returned no usable output; " \
                              "the rule-based analysis above was used instead."
        return text.strip()

    def explain(self, finding: Finding) -> str:
        if not self.is_model_backed:
            parts = [finding.description, finding.rationale, finding.remediation]
            return "\n\n".join(p for p in parts if p)
        prompt = prompts.build_explain_prompt(finding, self.include_evidence)
        try:
            text = self.backend.generate(prompts.SYSTEM_PROMPT, prompt)
        except Exception:
            text = ""
        return text.strip() or "\n\n".join(
            p for p in (finding.description, finding.rationale, finding.remediation) if p)

    def annotate(self, assessment: Assessment, limit: int = 5) -> int:
        """Attach per-finding model commentary to the worst findings."""
        if not self.is_model_backed:
            return 0
        done = 0
        for f in assessment.top_findings(limit):
            f.ai_analysis = self.explain(f)
            done += 1
        return done
