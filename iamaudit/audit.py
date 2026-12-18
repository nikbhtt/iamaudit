"""The checks. Each one looks at what a principal can actually do, through
inline policies, attached managed policies and its groups."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import date

from .match import all_resources, grants, service_wildcards
from .model import RANK, SEVERITIES, Finding, Policy, Principal, Statement

# Services where a wildcard on every resource is as good as admin.
ADMIN_EQUIVALENT_SERVICES = {"iam", "sts", "organizations"}

# Single actions that let a principal raise its own privileges.
ESCALATION_SINGLE = {
    "iam:CreatePolicyVersion": "publish a new default version of a policy it is attached to",
    "iam:SetDefaultPolicyVersion": "switch a policy to an older, broader version",
    "iam:AttachUserPolicy": "attach AdministratorAccess to a user",
    "iam:AttachGroupPolicy": "attach AdministratorAccess to a group it belongs to",
    "iam:AttachRolePolicy": "attach AdministratorAccess to a role it can assume",
    "iam:PutUserPolicy": "write an inline admin policy on a user",
    "iam:PutGroupPolicy": "write an inline admin policy on a group",
    "iam:PutRolePolicy": "write an inline admin policy on a role",
    "iam:CreateAccessKey": "create access keys for other users, including admins",
    "iam:CreateLoginProfile": "set a console password on a user that has none",
    "iam:UpdateLoginProfile": "reset another user's console password",
    "iam:UpdateAssumeRolePolicy": "make any role trust itself and assume it",
    "iam:AddUserToGroup": "add itself to an admin group",
    "lambda:UpdateFunctionCode": "replace the code of a function that runs with a more privileged role",
}

# PassRole plus a service that runs code with the passed role.
ESCALATION_PASSROLE = {
    "ec2:RunInstances": "start an EC2 instance with an admin instance profile",
    "lambda:CreateFunction": "create a Lambda function that runs as an admin role",
    "cloudformation:CreateStack": "deploy a CloudFormation stack with an admin service role",
    "glue:CreateDevEndpoint": "create a Glue endpoint that runs as an admin role",
    "ecs:RunTask": "run an ECS task with an admin task role",
}

# Reads that expose secrets or data when granted on every resource.
SENSITIVE_READS = ["secretsmanager:GetSecretValue", "ssm:GetParameter", "ssm:GetParameters",
                   "kms:Decrypt", "s3:GetObject", "dynamodb:Scan", "rds-db:connect"]

LEAST_PRIVILEGE_HINTS = {
    "s3": "list the bucket ARNs (arn:aws:s3:::BUCKET and arn:aws:s3:::BUCKET/*) and only the actions used, e.g. s3:GetObject, s3:PutObject, s3:ListBucket",
    "dynamodb": "list the table ARNs and the actions used, e.g. dynamodb:GetItem, dynamodb:PutItem, dynamodb:Query",
    "sqs": "list the queue ARNs and use sqs:SendMessage / sqs:ReceiveMessage / sqs:DeleteMessage as needed",
    "logs": "limit it to arn:aws:logs:REGION:ACCOUNT:log-group:NAME:* with logs:CreateLogStream and logs:PutLogEvents",
    "ec2": "split read (ec2:Describe*) from write actions and limit writes with an aws:ResourceTag condition",
    "lambda": "list the function ARNs and the actions used, e.g. lambda:InvokeFunction",
    "kms": "list the key ARNs and add a kms:ViaService condition",
    "secretsmanager": "list the secret ARNs (arn:aws:secretsmanager:REGION:ACCOUNT:secret:NAME-*)",
}

WEIGHT = {"critical": 40, "high": 15, "medium": 5, "low": 2, "info": 0}


@dataclass
class Report:
    findings: list[Finding]
    principals: list[Principal]
    warnings: list[str]
    scores: dict[str, int]
    as_of: date

    @property
    def score(self) -> int:
        return round(sum(self.scores.values()) / len(self.scores)) if self.scores else 100

    @property
    def grade(self) -> str:
        s = self.score
        return "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 60 else "D" if s >= 40 else "F"

    def counts(self) -> dict[str, int]:
        return {s: sum(1 for f in self.findings if f.severity == s) for s in SEVERITIES}


def _soften(sev: str, stmt: Statement) -> str:
    """A Condition block usually narrows a grant; lower the severity one step."""
    if stmt.condition and sev in ("critical", "high", "medium"):
        return SEVERITIES[RANK[sev] + 1]
    return sev


def _snippet(stmt: Statement) -> str:
    d = {"Effect": stmt.effect}
    if stmt.actions:
        d["Action"] = stmt.actions
    if stmt.not_actions:
        d["NotAction"] = stmt.not_actions
    d["Resource"] = stmt.resources or {"NotResource": stmt.not_resources}
    if stmt.condition:
        d["Condition"] = stmt.condition
    return json.dumps(d, separators=(",", ":"))[:300]


def _allow_statements(p: Principal):
    for pol, via in p.policies:
        for st in pol.statements:
            if st.allows:
                yield pol, via, st


def _who(p: Principal) -> str:
    return f"{p.kind}/{p.name}"


def _is_admin(st: Statement) -> bool:
    if not all_resources(st.resources, st.not_resources):
        return False
    return any(a == "*" or a.lower() == "iam:*" for a in st.actions)


def check_principal(p: Principal) -> list[Finding]:
    out: list[Finding] = []
    who = _who(p)
    # Group grants are reported once, on the group; a user's own statement
    # checks cover only what is attached to the user. Escalation and activity
    # checks below use everything the user can do.
    admin = any(_is_admin(st) for _, _, st in _allow_statements(p))
    for pol, via, st in _allow_statements(p):
        if p.kind == "user" and via.startswith("group "):
            continue
        if _is_admin(st):
            what = "every action" if "*" in st.actions else "all of IAM, which can grant itself anything"
            out.append(Finding("IAM001", _soften("critical", st), who, pol.name, via,
                               "Administrator-equivalent access",
                               f"Allows {what} on every resource.",
                               "Remove it from day-to-day identities; keep admin on a break-glass role that needs MFA "
                               "(aws:MultiFactorAuthPresent) and is monitored.", _snippet(st)))
            continue
        if st.not_actions:
            out.append(Finding("IAM002", _soften("high", st), who, pol.name, via,
                               "Allow with NotAction",
                               f"Grants everything except {', '.join(st.not_actions)}; any new AWS service is allowed automatically.",
                               "Replace NotAction with an explicit Action list.", _snippet(st)))
        if all_resources(st.resources, st.not_resources):
            for w in service_wildcards(st.actions):
                svc = w.split(":")[0].lower()
                sev = "critical" if svc in ADMIN_EQUIVALENT_SERVICES else "high"
                out.append(Finding("IAM003", _soften(sev, st), who, pol.name, via,
                                   f"Full {svc} access on every resource",
                                   f"{w} on Resource \"*\" allows every {svc} action, including deletes and policy changes.",
                                   "Scope it down: " + LEAST_PRIVILEGE_HINTS.get(svc, "list the specific actions and resource ARNs used") + ".",
                                   _snippet(st)))
            wild_svcs = {w.split(":")[0].lower() for w in service_wildcards(st.actions)}
            reads = [a for a in SENSITIVE_READS
                     if a.split(":")[0] not in wild_svcs and grants(st.actions, st.not_actions, a)]
            if reads and not st.not_actions and not st.condition:
                out.append(Finding("IAM006", "medium", who, pol.name, via,
                                   "Sensitive reads on every resource",
                                   f"{', '.join(reads)} on Resource \"*\" exposes every secret, key or object in the account.",
                                   "Name the secret, key or bucket ARNs this principal needs.", _snippet(st)))
    if not admin:
        out += _escalation(p)
    if p.trust:
        out += _trust(p)
    if p.kind == "user":
        direct = [pol.name for pol, via in p.policies if not via.startswith("group ")]
        if direct:
            out.append(Finding("IAM008", "low", who, ", ".join(direct), "direct",
                               "Permissions attached directly to a user",
                               f"{len(direct)} polic{'y' if len(direct) == 1 else 'ies'} attached to the user rather than a group, which makes access reviews harder.",
                               "Move the permissions to a group or a role and add the user to it."))
    return out


def _granting(p: Principal, action: str):
    for pol, via, st in _allow_statements(p):
        if grants(st.actions, st.not_actions, action) and (
                all_resources(st.resources, st.not_resources) or any("*" in r for r in st.resources)):
            return pol, via, st
    return None


def _escalation(p: Principal) -> list[Finding]:
    out = []
    who = _who(p)
    for action, how in ESCALATION_SINGLE.items():
        hit = _granting(p, action)
        if hit:
            pol, via, st = hit
            out.append(Finding("IAM004", _soften("high", st), who, pol.name, via,
                               f"Privilege escalation via {action}",
                               f"Can {how}, which leads to full admin.",
                               f"Remove {action} or limit it to specific, low-privilege resource ARNs.", _snippet(st)))
    pr = _granting(p, "iam:PassRole")
    if pr:
        pol, via, st = pr
        if all_resources(st.resources, st.not_resources):
            out.append(Finding("IAM005", _soften("high", st), who, pol.name, via,
                               "iam:PassRole on every role",
                               "Can hand any role, including admin roles, to an AWS service.",
                               "List the role ARNs it may pass and add an iam:PassedToService condition.", _snippet(st)))
        for action, how in ESCALATION_PASSROLE.items():
            hit = _granting(p, action)
            if hit:
                out.append(Finding("IAM004", _soften("high", st), who, pol.name if hit[0] is pol else f"{pol.name} + {hit[0].name}", via,
                                   f"Privilege escalation via iam:PassRole + {action}",
                                   f"Can {how}.",
                                   "Restrict iam:PassRole to the specific roles this workload needs.", _snippet(st)))
    return out


_ACCOUNT = re.compile(r"arn:aws:iam::(\d{12}):")


def _trust(p: Principal) -> list[Finding]:
    out = []
    own = (_ACCOUNT.search(p.arn) or [None, None])[1] if p.arn else None
    for st in p.trust.statements:
        if not st.allows:
            continue
        pr = st.principal
        aws = []
        if pr == "*":
            aws = ["*"]
        elif isinstance(pr, dict):
            v = pr.get("AWS", [])
            aws = v if isinstance(v, list) else [v]
        conds = json.dumps(st.condition).lower()
        for a in aws:
            if a == "*":
                if st.condition:
                    sev, detail = "high", "Any AWS account can assume this role if it meets the condition; check the condition is tight."
                else:
                    sev, detail = "critical", "Any AWS identity in any account can assume this role."
                out.append(Finding("IAM007", sev, _who(p), "trust policy", "trust",
                                   "Role can be assumed by anyone", detail,
                                   "Name the account or role ARNs allowed to assume it.", _snippet(st)))
                continue
            m = re.match(r"(?:arn:aws:iam::)?(\d{12})", str(a))
            if m and own and m.group(1) != own and "sts:externalid" not in conds:
                out.append(Finding("IAM007", "medium", _who(p), "trust policy", "trust",
                                   "Cross-account trust without an external ID",
                                   f"Account {m.group(1)} can assume this role with no sts:ExternalId check (confused-deputy risk).",
                                   "Add a Condition on sts:ExternalId agreed with the third party.", _snippet(st)))
    return out


def audit(principals: list[Principal], warnings: list[str] | None = None,
          as_of: date | None = None, stale_days: int = 90) -> Report:
    as_of = as_of or date.today()
    findings: list[Finding] = []
    scores: dict[str, int] = {}
    for p in principals:
        fs = check_principal(p)
        is_admin = any(_is_admin(st) for _, _, st in _allow_statements(p))
        privileged = is_admin or any(f.severity in ("critical", "high") and f.rule != "IAM007" for f in fs)
        if privileged and p.kind in ("user", "role"):
            ref = p.last_used or p.created
            age = (as_of - ref).days if ref else None
            if age is not None and age > stale_days:
                when = f"last used {p.last_used:%d %b %Y}" if p.last_used else f"never used since it was created on {p.created:%d %b %Y}"
                fs.append(Finding("IAM009", "critical" if is_admin else "high", _who(p), "-", "activity",
                                  "Admin and unused" if is_admin else "Privileged and unused",
                                  f"Has {'administrator' if is_admin else 'high-risk'} permissions but was {when} ({age} days).",
                                  "Remove the principal or its permissions; re-grant when there is a real need."))
        findings += fs
        seen = {(f.rule, f.title) for f in fs}
        penalty = sum(WEIGHT[next(f.severity for f in fs if (f.rule, f.title) == k)] for k in seen)
        scores[_who(p)] = max(0, 100 - penalty)
    findings.sort(key=Finding.key)
    return Report(findings, principals, list(warnings or []), scores, as_of)
