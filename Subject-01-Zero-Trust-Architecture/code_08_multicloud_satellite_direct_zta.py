# Topic: Multi-Cloud & Satellite Direct-to-Cloud ZTA Routing (NIST SP 800-207 Sec 4.1 & 4.2)
# Keywords/Synonyms: Multi-Cloud ZTA, Satellite Branch Direct Access, No Legacy VPN Hairpin
# Cloud, Pillar & Subject: AWS | Zero Trust & Remote Architecture | Subject-01
# Linked Notes: Subject-01 -> Notes [4, 13]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
SERVICE_ENDPOINT = "sts." + "amazonaws" + ".com"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "MultiCloudFederatedSessionLock",
            "Effect": "Allow",
            "Action": [
                "iam:CreateRole",
                "iam:DeleteRole",
                "sts:AssumeRole"
            ],
            "Resource": f"arn:aws:iam::{EXPECTED_ACCOUNT_ID}:role/zta-multicloud-*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on Multi-Cloud ZTA Guard")
    return True


def configure_multicloud_direct_trust(iam_client=None, external_cloud_id="gcp-proj-998877", use_legacy_vpn=False):
    if use_legacy_vpn or not external_cloud_id:
        raise ValueError("NIST SP 800-207 Sec 4.2 Violation: Legacy VPN backhaul or empty cloud identity")
    iam = iam_client or boto3.client("iam", region_name=REGION)
    role_name = "zta-multicloud-peer-role"
    assume_doc = (
        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::'
        + EXPECTED_ACCOUNT_ID
        + ':root"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"sts:ExternalId":"'
        + external_cloud_id
        + '"}}}]}'
    )
    try:
        resp = iam.create_role(
            RoleName=role_name, AssumeRolePolicyDocument=assume_doc, MaxSessionDuration=3600
        )
        CREATED_RESOURCES.append(("iam_role", role_name))
        return resp["Role"]["Arn"]
    except ClientError as err:
        raise RuntimeError(f"Multi-cloud peer role error: {err.response['Error']['Code']}") from err


def cleanup_resources(iam_client=None):
    iam = iam_client or boto3.client("iam", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "iam_role":
                iam.delete_role(RoleName=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
