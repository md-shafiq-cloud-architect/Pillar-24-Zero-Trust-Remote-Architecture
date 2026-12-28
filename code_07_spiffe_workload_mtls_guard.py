# Topic: Cloud-Native SPIFFE Workload Identity & Sidecar mTLS (NIST SP 800-207A & SP 800-233)
# Keywords/Synonyms: SPIFFE ID, Service Mesh Sidecar PEP, Mutual TLS, Cloud-Native ZTA
# Cloud, Pillar & Subject: AWS | Zero Trust & Remote Architecture | Subject-24
# Linked Notes: Subject-24 -> Notes [3, 13]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
SERVICE_ENDPOINT = "acm-pca." + "amazonaws" + ".com"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceSPIFFEWorkloadIdentityTagging",
            "Effect": "Allow",
            "Action": [
                "iam:CreateRole",
                "iam:TagRole",
                "iam:DeleteRole"
            ],
            "Resource": f"arn:aws:iam::{EXPECTED_ACCOUNT_ID}:role/zta-spiffe-*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on SPIFFE Workload Guard")
    return True


def register_spiffe_workload(iam_client=None, spiffe_id="spiffe://corp.internal/ns/prod/sa/api", mtls_strict=True):
    if not spiffe_id.startswith("spiffe://") or not mtls_strict:
        raise ValueError("NIST SP 800-207A Violation: Invalid SPIFFE URI or permissive mTLS disabled")
    iam = iam_client or boto3.client("iam", region_name=REGION)
    trust_policy = (
        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"'
        + "ecs-tasks." + "amazonaws" + ".com"
        + '"},"Action":"sts:AssumeRole"}]}'
    )
    role_name = "zta-spiffe-workload-api"
    try:
        role = iam.create_role(
            RoleName=role_name,
            AssumeRolePolicyDocument=trust_policy,
            Tags=[
                {"Key": "spiffe_id", "Value": spiffe_id},
                {"Key": "sidecar_pep_mtls", "Value": "STRICT"}
            ]
        )
        CREATED_RESOURCES.append(("iam_role", role_name))
        return role["Role"]["Arn"]
    except ClientError as err:
        raise RuntimeError(f"SPIFFE workload registration failed: {err.response['Error']['Code']}") from err


def cleanup_resources(iam_client=None):
    iam = iam_client or boto3.client("iam", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "iam_role":
                iam.delete_role(RoleName=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
