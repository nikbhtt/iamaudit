from iamaudit.match import all_resources, grants, matches, service_wildcards


def test_wildcards_are_case_insensitive_and_anchored():
    assert matches("s3:Get*", "s3:GetObject")
    assert matches("S3:get*", "s3:GetObject")
    assert matches("iam:?ass*", "iam:PassRole")
    assert not matches("s3:Get*", "s3:PutObject")
    assert not matches("s3:Get", "s3:GetObject")


def test_not_action_grants_everything_else():
    assert grants([], ["iam:*"], "lambda:CreateFunction")
    assert not grants([], ["iam:*"], "iam:PassRole")
    assert grants(["*"], [], "iam:PassRole")


def test_resource_and_service_helpers():
    assert all_resources(["*"], [])
    assert all_resources([], ["arn:aws:s3:::x"])
    assert not all_resources(["arn:aws:s3:::bucket/*"], [])
    assert service_wildcards(["s3:*", "ec2:Describe*", "*"]) == ["s3:*", "*"]
