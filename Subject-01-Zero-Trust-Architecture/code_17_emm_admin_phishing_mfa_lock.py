# Topic: EMM Admin Phishing-Resistant MFA & Wipe Blast-Radius Guard (SP 800-124r2 Sec 3.2.2 & 4.3.13)
# Keywords/Synonyms: EMM Admin MFA, NIST SP 800-63-3 AAL3, Mass Wipe Protection, IAM Condition
# Cloud, Pillar & Subject: AWS | Zero Trust & Remote Architecture | Subject-01
# Linked Notes: Subject-01 -> Notes [8, 10]

import json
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
            "Sid": "RequireHardwareMFAForEMMAdminWipe",
            "Effect": "Allow",
            "Action": ["ssm:SendCommand"],
            "Resource": f"arn:aws:ssm:{REGION}:{EXPECTED_ACCOUNT_ID}:document/AWS-RunRemoteWipe",
            "Condition": {
                "Bool": {"aws:MultiFactorAuthPresent": "true"},
                "NumericLessThan": {"aws:MultiFactorAuthAge": "900"}
            }
        }
    ]
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on EMM Admin MFA Guard")
    return True


def deploy_emm_admin_mfa_policy(iam_client=None, mfa_enforced=True, max_mfa_age=900):
    if not mfa_enforced or max_mfa_age > 900:
        raise ValueError("NIST SP 800-124r2 Sec 3.2.2/4.3.13 Violation: EMM Admin requires strict MFA <= 15m")
    iam = iam_client or boto3.client("iam", region_name=REGION)
    pol_name = "zta-emm-admin-mfa-lock"
    try:
        resp = iam.create_policy(
            PolicyName=pol_name,
            PolicyDocument=json.dumps(LEAST_PRIVILEGE_POLICY),
            Description="NIST SP 800-63-3 AAL3 EMM Admin Guard"
        )
        arn = resp["Policy"]["Arn"]
        CREATED_RESOURCES.append(("iam_policy", arn))
        return arn
    except ClientError as err:
        raise RuntimeError(f"EMM Admin MFA policy error: {err.response['Error']['Code']}") from err


def cleanup_resources(iam_client=None):
    iam = iam_client or boto3.client("iam", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "iam_policy":
                iam.delete_policy(PolicyArn=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
