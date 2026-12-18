"""Markdown, JSON and SARIF output."""
from __future__ import annotations

import json
from dataclasses import asdict

from .audit import Report

RULE_NAMES = {
    "IAM001": "Administrator-equivalent access",
    "IAM002": "Allow with NotAction",
    "IAM003": "Service wildcard on every resource",
    "IAM004": "Privilege escalation path",
    "IAM005": "iam:PassRole on every role",
    "IAM006": "Sensitive reads on every resource",
    "IAM007": "Over-permissive role trust",
    "IAM008": "Permissions attached directly to a user",
    "IAM009": "Privileged and unused principal",
}


def _cell(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def to_markdown(r: Report) -> str:
    c = r.counts()
    lines = [f"# IAM audit as of {r.as_of:%d %b %Y}", "",
             f"**Score {r.score}/100, grade {r.grade}.** {len(r.principals)} principals checked, "
             f"{len(r.findings)} findings: {c['critical']} critical, {c['high']} high, {c['medium']} medium, {c['low']} low.", ""]
    if r.findings:
        lines += ["## Findings", "", "| Severity | Principal | Rule | Finding | Policy (via) | Fix |", "|---|---|---|---|---|---|"]
        for f in r.findings:
            lines.append(f"| {f.severity.upper()} | {_cell(f.principal)} | {f.rule} | {_cell(f.title + '. ' + f.detail)} | "
                         f"{_cell(f.policy)} ({_cell(f.via)}) | {_cell(f.fix)} |")
        lines.append("")
    lines += ["## Scores by principal", "", "| Principal | Score |", "|---|---:|"]
    for who, s in sorted(r.scores.items(), key=lambda kv: (kv[1], kv[0])):
        lines.append(f"| {_cell(who)} | {s} |")
    if r.warnings:
        lines += ["", "## Warnings", ""] + [f"- {w}" for w in r.warnings]
    return "\n".join(lines) + "\n"


def to_json(r: Report) -> str:
    return json.dumps({
        "as_of": r.as_of.isoformat(), "score": r.score, "grade": r.grade, "counts": r.counts(),
        "scores": r.scores, "warnings": r.warnings,
        "findings": [asdict(f) for f in r.findings],
    }, indent=2)


_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def to_sarif(r: Report, uri: str = "iam") -> str:
    used = sorted({f.rule for f in r.findings})
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "iamaudit", "version": "0.1.0", "rules": [
                {"id": rid, "name": RULE_NAMES[rid], "shortDescription": {"text": RULE_NAMES[rid]}} for rid in used]}},
            "results": [{
                "ruleId": f.rule, "level": _LEVEL[f.severity],
                "message": {"text": f"{f.principal}: {f.title}. {f.detail} Fix: {f.fix}"},
                "properties": {"severity": f.severity, "policy": f.policy, "via": f.via},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}},
                               "logicalLocations": [{"name": f.principal, "kind": "member"}]}],
            } for f in r.findings],
        }],
    }, indent=2)
