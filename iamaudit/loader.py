"""Load IAM data from the JSON you can export yourself.

Two shapes are accepted:

* the output of ``aws iam get-account-authorization-details`` (users, groups,
  roles and managed policies in one file), and
* plain policy documents (``{"Version": ..., "Statement": [...]}``), one per
  file, for reviewing a policy before it is deployed.
"""
from __future__ import annotations

import json
from datetime import date, datetime
from pathlib import Path

from .model import Policy, Principal

# AWS managed policies that are commonly attached but often missing from an
# export filtered to local policies. Only their effect matters here.
KNOWN_AWS_POLICIES = {
    "arn:aws:iam::aws:policy/AdministratorAccess": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]},
    "arn:aws:iam::aws:policy/IAMFullAccess": {"Statement": [{"Effect": "Allow", "Action": ["iam:*", "organizations:DescribeAccount"], "Resource": "*"}]},
    "arn:aws:iam::aws:policy/PowerUserAccess": {"Statement": [
        {"Effect": "Allow", "NotAction": ["iam:*", "organizations:*", "account:*"], "Resource": "*"}]},
    "arn:aws:iam::aws:policy/AmazonS3FullAccess": {"Statement": [{"Effect": "Allow", "Action": ["s3:*", "s3-object-lambda:*"], "Resource": "*"}]},
    "arn:aws:iam::aws:policy/ReadOnlyAccess": {"Statement": [{"Effect": "Allow", "Action": ["s3:Get*", "s3:List*", "ec2:Describe*", "iam:Get*", "iam:List*"], "Resource": "*"}]},
}


class LoadError(ValueError):
    pass


def _date(v) -> date | None:
    if not v:
        return None
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00")).date()
    except ValueError:
        return None


def _policy_index(data: dict) -> dict[str, Policy]:
    idx: dict[str, Policy] = {}
    for p in data.get("Policies", []) or []:
        versions = p.get("PolicyVersionList") or []
        default = next((v for v in versions if v.get("IsDefaultVersion")), versions[0] if versions else None)
        if default is None:
            continue
        idx[p["Arn"]] = Policy.from_document(p.get("PolicyName", p["Arn"]), default.get("Document"), "managed", p["Arn"])
    for arn, doc in KNOWN_AWS_POLICIES.items():
        idx.setdefault(arn, Policy.from_document(arn.rsplit("/", 1)[-1], doc, "managed", arn))
    return idx


def _attached(entry: dict, idx: dict[str, Policy], via: str, warnings: list[str]) -> list[tuple[Policy, str]]:
    out = []
    for ap in entry.get("AttachedManagedPolicies", []) or []:
        arn = ap.get("PolicyArn", "")
        if arn in idx:
            out.append((idx[arn], via))
        else:
            warnings.append(f"managed policy {arn} is attached but not in the export; it was not checked")
    return out


def _inline(entry: dict, key: str, via: str) -> list[tuple[Policy, str]]:
    return [(Policy.from_document(p.get("PolicyName", "inline"), p.get("PolicyDocument"), "inline"), via)
            for p in entry.get(key, []) or []]


def from_authorization_details(data: dict) -> tuple[list[Principal], list[str]]:
    warnings: list[str] = []
    idx = _policy_index(data)
    groups: dict[str, list[tuple[Policy, str]]] = {}
    principals: list[Principal] = []
    for g in data.get("GroupDetailList", []) or []:
        pol = _inline(g, "GroupPolicyList", "inline") + _attached(g, idx, "attached", warnings)
        groups[g["GroupName"]] = pol
        principals.append(Principal("group", g["GroupName"], g.get("Arn", ""), pol, created=_date(g.get("CreateDate"))))
    for u in data.get("UserDetailList", []) or []:
        pol = _inline(u, "UserPolicyList", "inline") + _attached(u, idx, "attached", warnings)
        names = list(u.get("GroupList", []) or [])
        for gname in names:
            if gname not in groups:
                warnings.append(f"user {u['UserName']} is in group {gname}, which is not in the export")
            for p, how in groups.get(gname, []):
                pol.append((p, f"group {gname} ({how})"))
        principals.append(Principal("user", u["UserName"], u.get("Arn", ""), pol, groups=names,
                                    last_used=_date(u.get("PasswordLastUsed") or u.get("LastUsed")),
                                    created=_date(u.get("CreateDate"))))
    for r in data.get("RoleDetailList", []) or []:
        pol = _inline(r, "RolePolicyList", "inline") + _attached(r, idx, "attached", warnings)
        trust = r.get("AssumeRolePolicyDocument")
        principals.append(Principal(
            "role", r["RoleName"], r.get("Arn", ""), pol,
            trust=Policy.from_document("trust policy", trust, "trust") if trust else None,
            last_used=_date((r.get("RoleLastUsed") or {}).get("LastUsedDate")),
            created=_date(r.get("CreateDate"))))
    return principals, warnings


def load(paths: list[str | Path]) -> tuple[list[Principal], list[str]]:
    """Load every JSON file given (directories are searched for *.json)."""
    files: list[Path] = []
    for p in map(Path, paths):
        if p.is_dir():
            files.extend(sorted(p.rglob("*.json")))
        elif p.exists():
            files.append(p)
        else:
            raise LoadError(f"{p}: no such file or directory")
    if not files:
        raise LoadError("no JSON files found")
    principals: list[Principal] = []
    warnings: list[str] = []
    for f in files:
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except json.JSONDecodeError as e:
            raise LoadError(f"{f}: not valid JSON ({e.msg} at line {e.lineno})") from e
        if not isinstance(data, dict):
            raise LoadError(f"{f}: expected a JSON object")
        if any(k in data for k in ("UserDetailList", "RoleDetailList", "GroupDetailList")):
            ps, ws = from_authorization_details(data)
            principals += ps
            warnings += [f"{f.name}: {w}" for w in ws]
        elif "Statement" in data:
            pol = Policy.from_document(f.stem, data, "document")
            principals.append(Principal("policy", f.stem, str(f), [(pol, "document")]))
        else:
            raise LoadError(f"{f}: neither a policy document nor an account authorization export")
    return principals, warnings
