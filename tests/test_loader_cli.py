import json
from datetime import date

import pytest

from conftest import EXAMPLES, doc
from iamaudit.audit import audit
from iamaudit.cli import main
from iamaudit.loader import LoadError, load


def example_report():
    principals, warnings = load([EXAMPLES])
    return audit(principals, warnings, as_of=date(2026, 12, 18))


def test_group_permissions_reach_users_without_duplicate_findings():
    r = example_report()
    by = {}
    for f in r.findings:
        by.setdefault(f.principal, set()).add(f.rule)
    assert by["group/Admins"] == {"IAM001"}
    assert "IAM001" not in by["user/ops-breakglass"]            # reported once, on the group
    assert by["user/ops-breakglass"] == {"IAM009"}               # but the user is still known to be admin
    assert "user/analyst.ro" not in by and "role/data-pipeline" not in by


def test_every_planted_problem_is_found():
    r = example_report()
    got = {(f.principal, f.rule) for f in r.findings}
    for expected in [("group/Admins", "IAM001"), ("group/Developers", "IAM003"),
                     ("user/priya.dev", "IAM004"), ("user/priya.dev", "IAM005"), ("user/priya.dev", "IAM008"),
                     ("user/ci-bot", "IAM004"), ("user/ops-breakglass", "IAM009"),
                     ("role/app-reader", "IAM006"), ("role/vendor-audit", "IAM007"),
                     ("role/partner-upload", "IAM007"), ("role/old-deploy", "IAM002"), ("role/old-deploy", "IAM009"),
                     ("policy/ci-deploy", "IAM004")]:
        assert expected in got, expected


def test_only_default_policy_version_is_checked():
    # pipeline-s3-kms v1 (not default) had s3:* on *; it must not be reported.
    r = example_report()
    assert not [f for f in r.findings if f.principal == "role/data-pipeline"]


def test_url_encoded_documents_and_missing_policies(write):
    from urllib.parse import quote
    export = {"RoleDetailList": [{"RoleName": "r", "Arn": "arn:aws:iam::111122223333:role/r",
                                  "AssumeRolePolicyDocument": quote(json.dumps(doc({"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}))),
                                  "RolePolicyList": [], "AttachedManagedPolicies": [{"PolicyArn": "arn:aws:iam::111122223333:policy/gone"}]}]}
    principals, warnings = load([write("export.json", export)])
    assert principals[0].trust.statements[0].principal == {"AWS": "*"}
    assert any("policy/gone" in w for w in warnings)


def test_bad_input(write):
    with pytest.raises(LoadError, match="not valid JSON"):
        load([write("bad.json", "{nope")])
    with pytest.raises(LoadError, match="neither"):
        load([write("other.json", {"hello": 1})])


def test_cli_exit_codes_and_formats(write, tmp_path, capsys):
    assert main([str(EXAMPLES), "--as-of", "2026-12-18"]) == 1
    clean = write("clean.json", doc({"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}))
    assert main([str(clean)]) == 0
    assert main([str(EXAMPLES), "--fail-on", "never"]) == 0
    assert main([str(tmp_path / "missing.json")]) == 2
    capsys.readouterr()
    out = tmp_path / "r.sarif"
    main([str(EXAMPLES), "--as-of", "2026-12-18", "--format", "sarif", "--out", str(out)])
    sarif = json.loads(out.read_text())
    results = sarif["runs"][0]["results"]
    assert sarif["version"] == "2.1.0" and len(results) == 17
    assert {r["level"] for r in results} <= {"error", "warning", "note"}
    main([str(EXAMPLES), "--as-of", "2026-12-18", "--format", "json"])
    data = json.loads(capsys.readouterr().out)
    assert data["counts"]["critical"] == 3 and data["grade"] in "ABCDF"
