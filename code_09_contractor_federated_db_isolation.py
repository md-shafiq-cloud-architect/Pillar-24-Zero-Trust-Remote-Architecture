# Topic: Non-Employee Contractor & Cross-Enterprise DB Isolation (NIST SP 800-207 Sec 4.3 & 4.4)
# Keywords/Synonyms: Contractor Isolation, Cross-Enterprise Federated ID, Scoped DB Access
# Cloud, Pillar & Subject: AWS | Zero Trust & Remote Architecture | Subject-24
# Linked Notes: Subject-24 -> Notes [4]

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
            "Sid": "ScopedCrossEnterpriseDB1Only",
            "Effect": "Allow",
            "Action": ["rds-db:connect"],
            "Resource": f"arn:aws:rds-db:{REGION}:{EXPECTED_ACCOUNT_ID}:dbuser:db1-shared/partner_ro",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        },
        {
            "Sid": "ExplicitDenyInternalDB2",
            "Effect": "Deny",
            "Action": ["rds-db:connect", "ec2:DescribeInstances"],
            "Resource": f"arn:aws:rds-db:{REGION}:{EXPECTED_ACCOUNT_ID}:dbuser:db2-internal/*"
        }
    ]
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on Contractor Isolation Guard")
    return True


def provision_partner_scoped_access(iam_client=None, target_db="db1-shared", allow_lan_scan=False):
    if target_db != "db1-shared" or allow_lan_scan:
        raise ValueError("NIST SP 800-207 Sec 4.3/4.4 Violation: Unauthorized DB or LAN scan attempt")
    iam = iam_client or boto3.client("iam", region_name=REGION)
    role_name = "zta-partner-db1-scoped"
    trust_doc = (
        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::'
        + EXPECTED_ACCOUNT_ID + ':root"},"Action":"sts:AssumeRole"}]}'
    )
    try:
        role = iam.create_role(
            RoleName=role_name, AssumeRolePolicyDocument=trust_doc, MaxSessionDuration=3600
        )
        CREATED_RESOURCES.append(("iam_role", role_name))
        return role["Role"]["Arn"]
    except ClientError as err:
        raise RuntimeError(f"Contractor scoped access error: {err.response['Error']['Code']}") from err


def cleanup_resources(iam_client=None):
    iam = iam_client or boto3.client("iam", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "iam_role":
                iam.delete_role(RoleName=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
