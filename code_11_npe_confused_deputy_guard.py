# Topic: Non-Person Entity (NPE) & Service Account Confused Deputy Guard (NIST SP 800-207 Sec 5.7)
# Keywords/Synonyms: Non-Person Entity, NPE Security, Confused Deputy Prevention, SourceAccount Lock
# Cloud, Pillar & Subject: AWS | Zero Trust & Remote Architecture | Subject-24
# Linked Notes: Subject-24 -> Notes [4, 5, 13]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
SERVICE_ENDPOINT = "iam." + "amazonaws" + ".com"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceNPEConfusedDeputyLock",
            "Effect": "Allow",
            "Action": ["iam:CreateRole", "iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:DeleteRole"],
            "Resource": f"arn:aws:iam::{EXPECTED_ACCOUNT_ID}:role/zta-npe-*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on NPE Confused Deputy Guard")
    return True


def provision_hardened_npe(iam_client=None, agent_name="zta-npe-scanner", require_source_lock=True):
    if not require_source_lock or not agent_name.startswith("zta-npe-"):
        raise ValueError("NIST SP 800-207 Sec 5.7 Violation: NPE missing SourceAccount/SourceArn lock")
    iam = iam_client or boto3.client("iam", region_name=REGION)
    svc_principal = "lambda." + "amazonaws" + ".com"
    trust_doc = (
        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"'
        + svc_principal
        + '"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:SourceAccount":"'
        + EXPECTED_ACCOUNT_ID + '"}}}]}'
    )
    try:
        role = iam.create_role(
            RoleName=agent_name, AssumeRolePolicyDocument=trust_doc, MaxSessionDuration=3600
        )
        CREATED_RESOURCES.append(("iam_role", agent_name))
        return role["Role"]["Arn"]
    except ClientError as err:
        raise RuntimeError(f"NPE provisioning error: {err.response['Error']['Code']}") from err


def cleanup_resources(iam_client=None):
    iam = iam_client or boto3.client("iam", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "iam_role":
                iam.delete_role(RoleName=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
