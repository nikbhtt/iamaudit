"""IAM-style wildcard matching for actions and resources."""
from __future__ import annotations

import re
from functools import lru_cache


@lru_cache(maxsize=4096)
def _rx(pattern: str) -> re.Pattern:
    out = []
    for ch in pattern:
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        else:
            out.append(re.escape(ch))
    return re.compile("^" + "".join(out) + "$", re.IGNORECASE)


def matches(pattern: str, value: str) -> bool:
    """True if an IAM pattern such as ``s3:Get*`` covers ``value``."""
    return bool(_rx(pattern).match(value))


def grants(stmt_actions: list[str], stmt_not_actions: list[str], action: str) -> bool:
    """Does a statement's Action / NotAction block cover ``action``?"""
    if stmt_not_actions:
        return not any(matches(p, action) for p in stmt_not_actions)
    return any(matches(p, action) for p in stmt_actions)


def all_resources(resources: list[str], not_resources: list[str]) -> bool:
    """A statement applies to every resource if it lists ``*`` or uses NotResource."""
    return bool(not_resources) or any(r.strip() == "*" for r in resources)


def service_wildcards(actions: list[str]) -> list[str]:
    """Return entries like ``s3:*`` or ``*`` that grant a whole service."""
    return [a for a in actions if a == "*" or a.endswith(":*")]
