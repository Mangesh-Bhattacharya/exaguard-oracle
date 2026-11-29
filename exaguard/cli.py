"""Command line interface."""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import sys
from pathlib import Path

from . import __version__
from .ai import AIAdvisor, available_backends
from .checks import REGISTRY, run_all
from .core.collector import ALL_KEYS, Collector
from .core.model import Assessment, Status
from .core.platform_info import detect_host
from .report import render

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_ERROR = 3

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="exaguard",
        description="Oracle Exadata security assessment with a built-in local LLM advisor.",
        epilog="Runs on Windows, macOS and Linux. No cloud services, no API keys.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=f"exaguard {__version__}")

    sub = p.add_subparsers(dest="command")

    # ---- scan ----
    scan = sub.add_parser("scan", help="assess a host or an evidence bundle")
    src = scan.add_mutually_exclusive_group()
    src.add_argument("--bundle", metavar="DIR",
                     help="analyse captured command output from DIR instead of this host")
    src.add_argument("--demo", action="store_true",
                     help="run against the bundled sample rack (works with no Oracle software)")
    scan.add_argument("--profile", default="default", help="check profile to apply")
    scan.add_argument("--only", metavar="IDS",
                      help="comma-separated check IDs to run (e.g. EXA-OS-001,EXA-CELL-001)")
    scan.add_argument("--format", "-f", default="console",
                      choices=["console", "text", "json", "md", "markdown", "html", "sarif"],
                      help="output format (default: console)")
    scan.add_argument("--output", "-o", metavar="FILE", help="write the report to FILE")
    scan.add_argument("--verbose", "-v", action="store_true",
                      help="include rationale and remediation in console output")
    scan.add_argument("--show-pass", action="store_true", help="list controls that passed")
    scan.add_argument("--fail-on", default="high", choices=SEVERITY_ORDER + ["none"],
                      help="exit non-zero if a finding at or above this severity is open "
                           "(default: high)")
    scan.add_argument("--timeout", type=int, default=30,
                      help="per-command timeout in seconds (default: 30)")

    ai = scan.add_argument_group("local AI advisor")
    ai.add_argument("--ai", dest="ai", action="store_true", default=True,
                    help="use a local model if one is reachable (default)")
    ai.add_argument("--no-ai", dest="ai", action="store_false",
                    help="skip model generation and use the rule-based analyser only")
    ai.add_argument("--ai-backend", choices=["auto", "ollama", "openai", "heuristic"],
                    default="auto", help="which local runtime to use (default: auto-detect)")
    ai.add_argument("--ai-model", metavar="NAME",
                    help="model name, e.g. qwen2.5:3b-instruct (default: best available)")
    ai.add_argument("--ai-url", metavar="URL",
                    help="base URL of an OpenAI-compatible local server")
    ai.add_argument("--ai-timeout", type=int, default=300,
                    help="model generation timeout in seconds (default: 300)")
    ai.add_argument("--ai-include-evidence", action="store_true",
                    help="send raw evidence to the local model as well as finding metadata "
                         "(off by default - evidence may contain hostnames and account names)")
    ai.add_argument("--ai-annotate", type=int, metavar="N", default=0,
                    help="ask the model to explain the N worst findings individually")

    # ---- collect ----
    coll = sub.add_parser("collect", help="capture evidence from this host into a bundle")
    coll.add_argument("dest", help="directory to write the evidence bundle to")
    coll.add_argument("--timeout", type=int, default=30)

    # ---- checks ----
    lst = sub.add_parser("checks", help="list the control library")
    lst.add_argument("--json", action="store_true")

    # ---- doctor ----
    doc = sub.add_parser("doctor", help="show what this host and AI runtime can do")
    doc.add_argument("--json", action="store_true")
    doc.add_argument("--ai-model", metavar="NAME")
    doc.add_argument("--ai-url", metavar="URL")

    # ---- explain ----
    exp = sub.add_parser("explain", help="explain one control in depth using the local model")
    exp.add_argument("check_id")
    exp.add_argument("--bundle", metavar="DIR",
                     help="explain against a captured evidence bundle instead of this host")
    exp.add_argument("--ai-backend", choices=["auto", "ollama", "openai", "heuristic"],
                     default="auto")
    exp.add_argument("--ai-model", metavar="NAME")
    exp.add_argument("--ai-url", metavar="URL")
    return p


# ----------------------------------------------------------------------
def cmd_scan(args) -> int:
    host = detect_host()
    mode = "demo" if args.demo else ("bundle" if args.bundle else "live")
    try:
        collector = Collector(mode=mode, bundle_dir=args.bundle, host=host,
                              timeout=args.timeout)
    except (FileNotFoundError, ValueError) as exc:
        print(f"exaguard: {exc}", file=sys.stderr)
        return EXIT_USAGE

    only = [s.strip().upper() for s in args.only.split(",")] if args.only else None
    if only:
        unknown = [c for c in only if c not in REGISTRY]
        if unknown:
            print(f"exaguard: unknown check id(s): {', '.join(unknown)}", file=sys.stderr)
            return EXIT_USAGE

    assessment = Assessment(host=host.to_dict(), started_at=_now(), mode=mode,
                            tool_version=__version__, profile=args.profile)

    findings, errors = run_all(collector, host, profile=args.profile, only=only)
    assessment.findings = findings
    assessment.errors = errors

    advisor = AIAdvisor(prefer=args.ai_backend, model=args.ai_model, url=args.ai_url,
                        include_evidence=args.ai_include_evidence, enabled=args.ai,
                        timeout=args.ai_timeout)
    assessment.ai_backend = advisor.name
    if args.ai_annotate:
        advisor.annotate(assessment, limit=args.ai_annotate)
    assessment.ai_summary = advisor.summarise(assessment)
    assessment.finished_at = _now()

    text = render(assessment, args.format, verbose=args.verbose, show_pass=args.show_pass)
    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        print(f"report written to {out} ({len(text)} bytes)")
        print(f"score {assessment.score}/100 (grade {assessment.grade}), "
              f"{len([f for f in findings if f.counts_against_score])} open finding(s)")
    else:
        _write_stdout(text)

    if args.fail_on == "none":
        return EXIT_OK
    threshold = SEVERITY_ORDER.index(args.fail_on)
    for f in findings:
        if f.counts_against_score and f.severity.rank <= threshold:
            return EXIT_FINDINGS
    return EXIT_OK


def _write_stdout(text: str) -> None:
    """Write without blowing up on a legacy Windows code page."""
    try:
        print(text)
    except UnicodeEncodeError:
        sys.stdout.buffer.write(text.encode("utf-8", errors="replace") + b"\n")


def cmd_collect(args) -> int:
    host = detect_host()
    collector = Collector(mode="live", host=host, timeout=args.timeout)
    count = collector.export(args.dest)
    manifest = {
        "generated_at": _now(),
        "tool_version": __version__,
        "host": host.to_dict(),
        "files": count,
        "keys_attempted": ALL_KEYS,
    }
    Path(args.dest, "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"captured {count} evidence file(s) to {args.dest}")
    if count == 0:
        print("nothing was collectable on this host - run this on an Exadata compute node or "
              "storage cell, or use 'exaguard scan --demo' to see the tool work.")
    else:
        print(f"analyse it anywhere with: exaguard scan --bundle {args.dest}")
    return EXIT_OK


def cmd_checks(args) -> int:
    if args.json:
        print(json.dumps([{
            "id": c.id, "title": c.title, "component": c.component,
            "severity": c.severity.value, "requires": list(c.requires),
            "references": list(c.references), "tags": list(c.tags),
        } for c in sorted(REGISTRY.values(), key=lambda c: c.id)], indent=2))
        return EXIT_OK
    print(f"{len(REGISTRY)} controls\n")
    print(f"{'ID':<15} {'SEVERITY':<9} {'COMPONENT':<15} TITLE")
    print("-" * 90)
    for c in sorted(REGISTRY.values(), key=lambda c: (c.severity.rank, c.id)):
        print(f"{c.id:<15} {c.severity.value:<9} {c.component:<15} {c.title}")
    return EXIT_OK


def cmd_doctor(args) -> int:
    host = detect_host()
    backends = available_backends(model=args.ai_model, url=args.ai_url)
    info = {"host": host.to_dict(), "ai_backends": backends,
            "checks_registered": len(REGISTRY), "tool_version": __version__}
    if args.json:
        print(json.dumps(info, indent=2))
        return EXIT_OK

    print(f"ExaGuard {__version__}\n")
    print(f"host          : {host.hostname}")
    print(f"platform      : {host.os_name} {host.os_release} ({host.machine})")
    print(f"python        : {host.python_version}")
    print(f"detected role : {host.role}")
    print(f"controls      : {len(REGISTRY)} registered\n")

    print("Exadata tooling on PATH:")
    for name, present in host.exadata_tools.items():
        print(f"  {'yes' if present else ' no'}  {name}")
    print("\nOracle tooling on PATH:")
    for name, present in host.oracle_tools.items():
        print(f"  {'yes' if present else ' no'}  {name}")

    print("\nLocal AI runtimes:")
    for b in backends:
        print(f"  {'yes' if b['available'] else ' no'}  {b['name']:<20} {b['detail']}")
        if b.get("models"):
            print(f"        models: {', '.join(b['models'][:8])}")

    if not host.looks_like_exadata:
        print("\nThis host has no Exadata tooling, so the cell and compute-node controls will be")
        print("skipped. Two ways to get a full assessment from here:")
        print("  exaguard collect ./bundle      (run on a cell or compute node, then copy it over)")
        print("  exaguard scan --bundle ./bundle")
        print("  exaguard scan --demo           (sample rack, to see the whole pipeline)")
    if not any(b["available"] for b in backends if b["name"] != "heuristic"):
        print("\nNo local model found. The rule-based analyser will be used, which needs nothing.")
        print("For model-written briefings, install Ollama and pull a small free model:")
        print("  ollama pull qwen2.5:3b-instruct")
    return EXIT_OK


def cmd_explain(args) -> int:
    cid = args.check_id.upper()
    if cid not in REGISTRY:
        print(f"exaguard: unknown check id {cid}. Run 'exaguard checks' to list them.",
              file=sys.stderr)
        return EXIT_USAGE
    chk = REGISTRY[cid]
    host = detect_host()

    # Explain this host's own evidence, not the sample rack's. Falling back to
    # the demo bundle silently would describe a fictional cell's configuration
    # as though it were the reader's, which is exactly the mistake an
    # evidence-based tool must not make. The source is always stated.
    if args.bundle:
        try:
            collector = Collector(mode="bundle", bundle_dir=args.bundle, host=host)
        except (FileNotFoundError, ValueError) as exc:
            print(f"exaguard: {exc}", file=sys.stderr)
            return EXIT_USAGE
        source = f"bundle {args.bundle}"
    else:
        collector = Collector(mode="live", host=host)
        source = f"this host ({host.hostname})"

    if any(not collector.available(k) for k in chk.requires):
        collector = Collector(mode="demo")
        source = ("bundled sample rack - no evidence for this control "
                  f"on {'that bundle' if args.bundle else 'this host'}")

    from .core.model import Finding
    try:
        result = chk.fn(collector, host, chk)
    except Exception:
        result = None
    finding = result if isinstance(result, Finding) else (
        result[0] if isinstance(result, list) and result else
        Finding(check_id=cid, title=chk.title, status=Status.FAIL, severity=chk.severity,
                component=chk.component))
    advisor = AIAdvisor(prefer=args.ai_backend, model=args.ai_model, url=args.ai_url,
                        include_evidence=True)
    print(f"{cid} - {chk.title}")
    print(f"severity: {chk.severity.value}   component: {chk.component}")
    if chk.references:
        print(f"references: {'; '.join(chk.references)}")
    print(f"evidence: {source}")
    print(f"advisor: {advisor.name}\n")
    _write_stdout(advisor.explain(finding))
    return EXIT_OK


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return EXIT_USAGE
    try:
        return {
            "scan": cmd_scan, "collect": cmd_collect, "checks": cmd_checks,
            "doctor": cmd_doctor, "explain": cmd_explain,
        }[args.command](args)
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return EXIT_ERROR
    except BrokenPipeError:
        # Someone piped us into `head` or `more`. Exit quietly instead of
        # dumping a traceback, and keep the interpreter from complaining
        # again when it flushes stdout at shutdown.
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except Exception:
            pass
        return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
