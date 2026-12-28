# Topic: Telework 8-Hour Max Session & 30-Minute Idle Re-Authentication (NIST SP 800-46r2 Sec 3.3.1)
# Keywords/Synonyms: Session Timeout, 30 Minute Idle Lock, 8 Hour Re-Authentication, FIDO2 MFA
# Cloud, Pillar & Subject: AWS | Enterprise Telework & Remote BYOD | Subject-02
# Linked Notes: Subject-02 -> Notes [3, 6]

import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
SERVICE_ENDPOINT = "ssm." + "amazonaws" + ".com"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceTeleworkSessionReauthLimits",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": f"arn:aws:ssm:{REGION}:{EXPECTED_ACCOUNT_ID}:parameter/telework/session/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on Session Re-Auth Guard")
    return True

def enforce_session_reauth_limits(ssm_client=None, max_session_hours=8, idle_timeout_min=30, mfa_aal3=True):
    if max_session_hours > 8 or idle_timeout_min > 30 or not mfa_aal3:
        raise ValueError("NIST SP 800-46r2 Sec 3.3.1 Violation: Session >8h, idle >30m, or non-MFA rejected")
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    key = "/telework/session/reauth-policy"
    try:
        ssm.put_parameter(
            Name=key,
            Value=json.dumps({"max_hours": max_session_hours, "idle_min": idle_timeout_min, "mfa": "SP800-63-4"}),
            Type="String",
            Overwrite=True
        )
        CREATED_RESOURCES.append(("ssm_param", key))
        return key
    except ClientError as err:
        raise RuntimeError(f"Session re-auth policy error: {err.response['Error']['Code']}") from err

def cleanup_resources(ssm_client=None):
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "ssm_param":
                ssm.delete_parameter(Name=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
