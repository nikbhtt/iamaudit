"""Plain data types shared by the loader, the rules and the reports."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date

SEVERITIES = ("critical", "high", "medium", "low", "info")
RANK = {s: i for i, s in enumerate(SEVERITIES)}


def _as_list(v) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


@dataclass
class Statement:
    effect: str
    actions: list[str]
    not_actions: list[str]
    resources: list[str]
    not_resources: list[str]
    condition: dict
    principal: object = None
    sid: str = ""

    @classmethod
    def from_json(cls, raw: dict) -> "Statement":
        return cls(
            effect=str(raw.get("Effect", "")).capitalize(),
            actions=[str(a) for a in _as_list(raw.get("Action"))],
            not_actions=[str(a) for a in _as_list(raw.get("NotAction"))],
            resources=[str(r) for r in _as_list(raw.get("Resource"))],
            not_resources=[str(r) for r in _as_list(raw.get("NotResource"))],
            condition=raw.get("Condition") or {},
            principal=raw.get("Principal"),
            sid=str(raw.get("Sid", "")),
        )

    @property
    def allows(self) -> bool:
        return self.effect == "Allow"


@dataclass
class Policy:
    name: str
    statements: list[Statement]
    source: str            # "inline", "managed" or "trust"
    arn: str = ""

    @classmethod
    def from_document(cls, name: str, doc, source: str, arn: str = "") -> "Policy":
        if isinstance(doc, str):
            import json
            from urllib.parse import unquote
            doc = json.loads(unquote(doc))
        stmts = [Statement.from_json(s) for s in _as_list((doc or {}).get("Statement"))]
        return cls(name=name, statements=stmts, source=source, arn=arn)


@dataclass
class Principal:
    kind: str              # "user", "group", "role" or "policy" (a standalone document)
    name: str
    arn: str = ""
    policies: list[tuple[Policy, str]] = field(default_factory=list)   # (policy, how it is attached)
    trust: Policy | None = None
    groups: list[str] = field(default_factory=list)
    last_used: date | None = None
    created: date | None = None


@dataclass
class Finding:
    rule: str
    severity: str
    principal: str
    policy: str
    via: str
    title: str
    detail: str
    fix: str
    statement: str = ""

    def key(self) -> tuple:
        return (RANK[self.severity], self.principal, self.rule, self.policy)
