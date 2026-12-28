# Topic: Mobile Application Management (MAM) & App Vetting Allowlist Gate (SP 800-124r2 Sec 4.2.2 & 4.2.4)
# Keywords/Synonyms: Mobile App Vetting, MAM Allowlist, Anti-Sideloading, Binary Hash Attestation
# Cloud, Pillar & Subject: AWS | Zero Trust & Remote Architecture | Subject-01
# Linked Notes: Subject-01 -> Notes [9, 10]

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
            "Sid": "MAMAppVettingAllowlistGuard",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": f"arn:aws:ssm:{REGION}:{EXPECTED_ACCOUNT_ID}:parameter/zta/mam/vetted/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on MAM App Vetting Gate")
    return True


def approve_vetted_mobile_app(ssm_client=None, app_id="com.corp.vault", sha256_digest="a" * 64, sideloaded=False):
    if sideloaded or len(sha256_digest) != 64:
        raise ValueError("NIST SP 800-124r2 Sec 4.2.4 Violation: Sideloaded or unverified binary hash rejected")
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    param_key = f"/zta/mam/vetted/{app_id}"
    try:
        ssm.put_parameter(
            Name=param_key,
            Value=json.dumps({"app_id": app_id, "sha256": sha256_digest, "vetted": True}),
            Type="String",
            Overwrite=True
        )
        CREATED_RESOURCES.append(("ssm_param", param_key))
        return param_key
    except ClientError as err:
        raise RuntimeError(f"MAM App Vetting storage error: {err.response['Error']['Code']}") from err


def cleanup_resources(ssm_client=None):
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "ssm_param":
                ssm.delete_parameter(Name=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
