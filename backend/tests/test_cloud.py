import json
import shutil

import boto3
import pytest
from moto import mock_aws

from unisec import engine
from unisec.scanners import cloud


def test_infrastructure_files(infra):
    findings, checks = engine.run_checks("cloud", str(infra))
    rules = {}
    for f in findings:
        rules.setdefault(f.rule_id.removeprefix("cloud."), []).append(f)
    assert {"tf.ingress", "tf.s3-acl", "tf.rds-public", "tf.secret", "tf.iam-admin", "unread", "docker.latest", "docker.secret",
            "docker.pipe-shell", "docker.root", "compose.privileged", "compose.socket", "compose.secret", "k8s.host-ns",
            "k8s.privileged", "k8s.secret", "k8s.rbac", "k8s.escalation", "k8s.limits"} <= rules.keys()
    assert [(f.severity, f.evidence, f.location) for f in rules["tf.ingress"]] == [("high", "port 22", "main.tf:3")]  # 443 is fine
    assert sorted(f.title for f in rules["tf.iam-admin"]) == ["IAM policy grants everything: aws_iam_policy.all",
                                                              "IAM policy grants everything: aws_iam_policy_document.all"]
    assert "tf.encryption" not in rules
    assert [f.location for f in rules["docker.root"]] == ["Dockerfile:1"]
    assert not any("[good]" in f.title for f in findings)
    assert rules["k8s.rbac"][0].location.startswith("k8s.yaml:")
    text = " ".join(f.model_dump_json() for f in findings)
    assert not any(s in text for s in ("hunter2", "Sup3rSecretValue", "abcdef123456"))
    assert checks["checkov"].startswith("skipped")


def test_nothing_to_scan_is_a_failure(tmp_path):
    (tmp_path / "empty").mkdir()
    with pytest.raises(RuntimeError):
        engine.run_checks("cloud", str(tmp_path / "empty"))


@mock_aws
def test_aws_account(monkeypatch):
    for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        monkeypatch.setenv(k, "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    s3, iam, ec2 = boto3.client("s3"), boto3.client("iam"), boto3.client("ec2")
    s3.create_bucket(Bucket="open-bucket", ACL="public-read")
    s3.create_bucket(Bucket="safe-bucket")
    s3.put_public_access_block(Bucket="safe-bucket", PublicAccessBlockConfiguration=dict.fromkeys(
        ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"), True))
    iam.create_user(UserName="bob")
    iam.create_login_profile(UserName="bob", Password="x" * 20)
    arn = iam.create_policy(PolicyName="god", PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "*", "Resource": "*"}]}))["Policy"]["Arn"]
    iam.attach_user_policy(UserName="bob", PolicyArn=arn)
    group = ec2.create_security_group(GroupName="db", Description="d")["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=group, IpProtocol="tcp", FromPort=3306, ToPort=3306, CidrIp="0.0.0.0/0")
    boto3.client("rds").create_db_instance(DBInstanceIdentifier="d1", DBInstanceClass="db.t3.micro", Engine="mysql",
                                           AllocatedStorage=5, PubliclyAccessible=True, MasterUsername="a", MasterUserPassword="b" * 9)
    findings, checks = engine.run_checks("cloud", "aws:123456789012")
    assert set(checks.values()) == {"ok"}, checks
    titles = {f.title for f in findings}
    assert {"Public storage bucket: open-bucket", "Console user without MFA: bob", "IAM policy grants everything: god",
            "Firewall rule open to the internet: db", "Database reachable from the internet: d1", "CloudTrail is off"} <= titles
    assert not any("safe-bucket" in t for t in titles)
    with pytest.raises(RuntimeError, match="different account"):
        engine.run_checks("cloud", "aws:999999999999")


@pytest.mark.external
@pytest.mark.skipif(not shutil.which("checkov"), reason="checkov is not installed")
def test_real_checkov(infra):
    found = cloud.checkov(infra)
    assert any(f.location.startswith("main.tf:") for f in found)
    assert any(f.location.startswith("Dockerfile:") for f in found)
