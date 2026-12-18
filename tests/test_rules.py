from datetime import date

from conftest import doc
from iamaudit.audit import audit
from iamaudit.loader import load
from iamaudit.model import Policy, Principal


def run(*statements, kind="policy", **kw):
    p = Principal(kind, "p", "", [(Policy.from_document("pol", doc(*statements), "document"), "document")], **kw)
    return audit([p], as_of=date(2026, 12, 18))


def rules(report):
    return sorted({(f.rule, f.severity) for f in report.findings})


def test_star_star_is_admin_and_suppresses_escalation_noise():
    r = run({"Effect": "Allow", "Action": "*", "Resource": "*"})
    assert rules(r) == [("IAM001", "critical")]
    assert r.scores["policy/p"] == 60


def test_iam_star_is_admin_equivalent():
    assert ("IAM001", "critical") in rules(run({"Effect": "Allow", "Action": "iam:*", "Resource": "*"}))


def test_condition_lowers_severity_one_step():
    r = run({"Effect": "Allow", "Action": "s3:*", "Resource": "*",
             "Condition": {"StringEquals": {"aws:RequestedRegion": "ap-south-1"}}})
    assert rules(r) == [("IAM003", "medium")]


def test_scoped_resources_are_not_flagged():
    r = run({"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::reports/*"},
            {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": "*",
             "Condition": {"StringEquals": {"kms:ViaService": "s3.ap-south-1.amazonaws.com"}}})
    assert r.findings == [] and r.grade == "A"


def test_passrole_combination_is_an_escalation_path():
    r = run({"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances"], "Resource": "*"})
    titles = {f.title for f in r.findings}
    assert "Privilege escalation via iam:PassRole + ec2:RunInstances" in titles
    assert "iam:PassRole on every role" in titles


def test_deny_statements_and_reads_without_wildcard_are_ignored():
    r = run({"Effect": "Deny", "Action": "*", "Resource": "*"},
            {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue",
             "Resource": "arn:aws:secretsmanager:ap-south-1:111122223333:secret:app-*"})
    assert r.findings == []


def test_trust_policy_checks():
    def role(principal, cond=None):
        st = {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}
        if cond:
            st["Condition"] = cond
        return Principal("role", "r", "arn:aws:iam::111122223333:role/r", [],
                         trust=Policy.from_document("trust", doc(st), "trust"))
    public = audit([role({"AWS": "*"})], as_of=date(2026, 12, 18))
    assert rules(public) == [("IAM007", "critical")]
    vendor = audit([role({"AWS": "arn:aws:iam::444455556666:root"})], as_of=date(2026, 12, 18))
    assert rules(vendor) == [("IAM007", "medium")]
    safe = audit([role({"AWS": "arn:aws:iam::444455556666:root"}, {"StringEquals": {"sts:ExternalId": "x1"}})],
                 as_of=date(2026, 12, 18))
    assert safe.findings == []
    same_account = audit([role({"AWS": "arn:aws:iam::111122223333:root"})], as_of=date(2026, 12, 18))
    assert same_account.findings == []


def test_stale_privileged_principal(write):
    p = Principal("role", "old", "", [(Policy.from_document("x", doc({"Effect": "Allow", "Action": "s3:*", "Resource": "*"}), "inline"), "inline")],
                  created=date(2025, 1, 1))
    r = audit([p], as_of=date(2026, 12, 18), stale_days=90)
    assert ("IAM009", "high") in rules(r)
    p.last_used = date(2026, 12, 1)
    assert ("IAM009", "high") not in rules(audit([p], as_of=date(2026, 12, 18), stale_days=90))
