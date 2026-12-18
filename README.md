# iamaudit

[![CI](https://github.com/nikbhtt/iamaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/nikbhtt/iamaudit/actions/workflows/ci.yml)

Reads the IAM data you export from **your own** AWS account and tells you which users, groups and roles can do far more than they should: admin-equivalent grants, privilege-escalation paths, roles that anyone can assume, and privileged identities nobody has used in months. Every finding comes with a concrete least-privilege fix.

It is a read-only, offline tool. It never calls AWS and never needs credentials; you give it JSON.

## The problem

IAM drifts. A developer gets `s3:*` "just for now", a CI user is allowed `iam:CreatePolicyVersion` to update its own policy, a vendor role is created without an external ID, and a break-glass admin user sits unused for half a year. None of these show up as errors, and the AWS console shows policies one at a time, not what a user ends up with once group memberships and managed policies are added together.

`iamaudit` resolves that: for each principal it combines inline policies, attached managed policies (default version only) and group policies, then runs the checks below.

## Quick start

```bash
pip install git+https://github.com/nikbhtt/iamaudit

# In your account (read-only permission iam:GetAccountAuthorizationDetails):
aws iam get-account-authorization-details > auth.json

iamaudit auth.json
iamaudit auth.json --format sarif --out iam.sarif      # for GitHub code scanning
iamaudit policies/                                      # review policy documents before deploying them
```

Output for the bundled synthetic account (`iamaudit examples --as-of 2026-12-18`), first rows:

```
Score 79/100, grade B. 13 principals checked, 17 findings: 3 critical, 9 high, 3 medium, 2 low.

CRITICAL  group/Admins          IAM001  Administrator-equivalent access (AdministratorAccess, attached)
CRITICAL  role/partner-upload   IAM007  Role can be assumed by anyone
CRITICAL  user/ops-breakglass   IAM009  Admin and unused: last used 01 Jun 2026 (200 days)
HIGH      group/Developers      IAM003  Full s3 access on every resource
          fix: list the bucket ARNs (arn:aws:s3:::BUCKET and arn:aws:s3:::BUCKET/*) and only the actions used
HIGH      user/priya.dev        IAM004  Privilege escalation via iam:PassRole + lambda:CreateFunction
...
```

## Checks

| Rule | Severity | What it finds |
|---|---|---|
| IAM001 | critical | `*` or `iam:*` on every resource: administrator-equivalent |
| IAM002 | high | `Allow` with `NotAction`: every service not listed, including future ones |
| IAM003 | high (critical for iam, sts, organizations) | a whole service (`s3:*`) on `Resource: "*"` |
| IAM004 | high | privilege-escalation paths: `iam:CreatePolicyVersion`, `Attach*/Put*Policy`, `CreateAccessKey`, `UpdateLoginProfile`, `UpdateAssumeRolePolicy`, `AddUserToGroup`, `lambda:UpdateFunctionCode`, and `iam:PassRole` combined with EC2, Lambda, CloudFormation, Glue or ECS |
| IAM005 | high | `iam:PassRole` on every role |
| IAM006 | medium | secret and data reads (`secretsmanager:GetSecretValue`, `ssm:GetParameter`, `kms:Decrypt`, `s3:GetObject`, …) on every resource with no condition |
| IAM007 | critical / medium | role trust that allows any AWS identity, or another account without an `sts:ExternalId` condition |
| IAM008 | low | policies attached straight to a user instead of a group |
| IAM009 | critical / high | admin or high-risk principals unused for more than `--stale-days` (default 90), or never used |

A `Condition` block lowers a finding by one severity step, because it usually narrows the grant; the condition is shown so you can judge it. Deny statements are not treated as grants.

## How a principal's access is resolved

- **Users** get their inline and attached policies plus everything from their groups. Group grants are reported once, on the group, so a 40-person group does not produce 40 copies of the same finding; escalation and staleness checks still use the user's full combined access.
- **Managed policies** are read from the export's `Policies` list using the default version only. A non-default version with `s3:*` is ignored, because it is not in effect.
- **AWS managed policies** that are attached but missing from the export (for example when it was filtered to local policies) are recognised for the common ones (AdministratorAccess, PowerUserAccess, IAMFullAccess, AmazonS3FullAccess, ReadOnlyAccess) using abbreviated copies. Any other missing policy is listed as a warning rather than silently skipped. For full accuracy, export without a filter.
- **Last used** comes from `RoleLastUsed` for roles, and from `PasswordLastUsed` or `LastUsed` for users if you merge it in from `aws iam list-users` or the credential report.

## Score

Each principal starts at 100 and loses 40 per distinct critical, 15 per high, 5 per medium and 2 per low finding. The account score is the average; grade A is 90 or above, B 75, C 60, D 40.

## Options and exit codes

```
iamaudit PATH [PATH ...] [--format md|json|sarif] [--out FILE]
         [--fail-on critical|high|medium|low|never] [--stale-days 90] [--as-of YYYY-MM-DD]
```

| Exit | Meaning |
|---|---|
| 0 | nothing at or above `--fail-on` (default `high`) |
| 1 | at least one such finding, so a CI job or nightly check fails |
| 2 | unreadable input: missing file, invalid JSON, unknown document shape |

## Scope and limits

- Defensive review of accounts you own or are authorised to audit. It reads exports; it does not test or exploit anything.
- It does not evaluate SCPs, permission boundaries, resource policies or session policies, which can further restrict access. Treat findings as "this identity is allowed by its own policies", which is what an access review needs.
- Wildcard matching follows IAM rules (`*`, `?`, case-insensitive actions).

## Tests

```bash
pip install -e ".[dev]"
pytest -q
```

17 tests cover wildcard and `NotAction` semantics, every rule, condition softening, trust policies (public, cross-account, external ID, same account), group resolution without duplicate findings, default-version handling, URL-encoded documents from the AWS CLI, every planted problem in the example account, SARIF output and exit codes.

No runtime dependencies; Python 3.10+.

## License

MIT
