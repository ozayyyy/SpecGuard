"""Command-line interface for rattle-contract-linter (SpecGuard)."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .core import SEVERITY_ORDER, lint_paths
from .rules import RULES, RULES_BY_ID


def _format_text(findings):
    lines = []
    for f in findings:
        lines.append(f"{f.path}:{f.line}:{f.column}: {f.severity}: "
                     f"{f.rule_id} {RULES_BY_ID[f.rule_id].name}: {f.message}")
        if f.snippet:
            lines.append(f"    {f.snippet}")
    counts = {s: sum(1 for f in findings if f.severity == s)
              for s in ("error", "warning", "info")}
    lines.append(f"{len(findings)} finding(s): {counts['error']} error, "
                 f"{counts['warning']} warning, {counts['info']} info")
    return "\n".join(lines)


def _format_sarif(findings):
    level = {"error": "error", "warning": "warning", "info": "note"}
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "rattle-contract-linter",
                "informationUri": "https://github.com/anthropics/rattle",
                "version": __version__,
                "rules": [{
                    "id": r.id,
                    "name": r.name,
                    "shortDescription": {"text": r.summary},
                    "fullDescription": {"text": r.explanation},
                    "defaultConfiguration": {"level": level[r.severity]},
                } for r in RULES],
            }},
            "results": [{
                "ruleId": f.rule_id,
                "level": level[f.severity],
                "message": {"text": f.message},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f.path},
                    "region": {"startLine": f.line, "startColumn": f.column,
                               "snippet": {"text": f.snippet}},
                }}],
            } for f in findings],
        }],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="rattle-contract-linter",
        description="Rattle Contract Linter (SpecGuard): lint misleading and "
                    "vacuous contracts in Anthropic Rattle / AnTT code.")
    parser.add_argument("paths", nargs="*", default=["."],
                        help="files or directories to scan (default: .)")
    parser.add_argument("--format", choices=("text", "json", "sarif"),
                        default="text", help="output format (default: text)")
    parser.add_argument("--fail-on", choices=("error", "warning", "never"),
                        default="error",
                        help="lowest severity that makes the exit code 1")
    parser.add_argument("--rules", metavar="RCL001,RCL005",
                        help="comma-separated rule IDs to enable (default: all)")
    parser.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                        help="glob of paths to skip (repeatable)")
    parser.add_argument("--list-rules", action="store_true",
                        help="list all rules and exit")
    parser.add_argument("--version", action="version",
                        version=f"rattle-contract-linter {__version__}")
    args = parser.parse_args(argv)

    if args.list_rules:
        for r in RULES:
            print(f"{r.id}  {r.severity:7}  {r.name}: {r.summary}")
        return 0

    enabled = None
    if args.rules:
        enabled = [r.strip().upper() for r in args.rules.split(",") if r.strip()]
        unknown = [r for r in enabled if r not in RULES_BY_ID]
        if unknown:
            parser.error(f"unknown rule id(s): {', '.join(unknown)}")

    findings = lint_paths(args.paths, excludes=args.exclude, enabled=enabled)

    if args.format == "json":
        print(json.dumps([f.to_dict() for f in findings], indent=2,
                         ensure_ascii=False))
    elif args.format == "sarif":
        print(_format_sarif(findings))
    else:
        print(_format_text(findings))

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on]
    return 1 if any(SEVERITY_ORDER[f.severity] >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
