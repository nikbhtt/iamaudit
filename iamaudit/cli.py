"""iamaudit PATH [PATH ...] [options]

Exit codes: 0 nothing at or above --fail-on, 1 findings at or above it,
2 bad input.
"""
from __future__ import annotations

import argparse
import sys
from datetime import date
from pathlib import Path

from .audit import audit
from .loader import LoadError, load
from .model import RANK
from .report import to_json, to_markdown, to_sarif


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="iamaudit", description="Audit AWS IAM policies you own for over-broad and escalation-prone grants.")
    ap.add_argument("paths", nargs="+", help="account authorization export(s), policy documents or folders of them")
    ap.add_argument("--format", choices=["md", "json", "sarif"], default="md")
    ap.add_argument("--out", help="write the report here instead of stdout")
    ap.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "never"], default="high")
    ap.add_argument("--stale-days", type=int, default=90, help="flag privileged principals unused for longer than this")
    ap.add_argument("--as-of", help="date to measure staleness from (default today)")
    a = ap.parse_args(argv)
    try:
        principals, warnings = load(a.paths)
        as_of = date.fromisoformat(a.as_of) if a.as_of else None
    except (LoadError, ValueError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    r = audit(principals, warnings, as_of=as_of, stale_days=a.stale_days)
    text = {"md": to_markdown, "json": to_json, "sarif": to_sarif}[a.format](r)
    if a.out:
        Path(a.out).write_text(text, encoding="utf-8")
        print(f"wrote {a.out}: score {r.score}, {len(r.findings)} findings", file=sys.stderr)
    else:
        sys.stdout.write(text)
    if a.fail_on == "never":
        return 0
    return 1 if any(RANK[f.severity] <= RANK[a.fail_on] for f in r.findings) else 0
