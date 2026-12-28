# Topic: Telework Device Category Access Tiers & Kiosk Blocker (NIST SP 800-46r2 Sec 4 & Table 5-1)
# Keywords/Synonyms: Access Tiers, GFE vs BYOD vs Kiosk, Unknown Device Blocker, PII Sensitivity Tier
# Cloud, Pillar & Subject: AWS | Enterprise Telework & Remote BYOD | Subject-02
# Linked Notes: Subject-02 -> Notes [1, 3, 4]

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
            "Sid": "EnforceTable51DeviceAccessTiers",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": f"arn:aws:ssm:{REGION}:{EXPECTED_ACCOUNT_ID}:parameter/telework/tiers/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on Access Tiers Guard")
    return True

def evaluate_device_access_tier(ssm_client=None, device_category="GFE", data_sensitivity="HIGH_PII"):
    if device_category in ("UNKNOWN", "HOTEL_KIOSK") or (device_category == "BYOD" and data_sensitivity == "HIGH_PII"):
        raise ValueError("NIST SP 800-46r2 Table 5-1 Violation: Unknown/Kiosk devices or BYOD high-PII access denied")
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    key = f"/telework/tiers/{device_category.lower()}"
    try:
        ssm.put_parameter(
            Name=key,
            Value=json.dumps({"category": device_category, "sensitivity": data_sensitivity, "allowed": True}),
            Type="String",
            Overwrite=True
        )
        CREATED_RESOURCES.append(("ssm_param", key))
        return key
    except ClientError as err:
        raise RuntimeError(f"Access tier write error: {err.response['Error']['Code']}") from err

def cleanup_resources(ssm_client=None):
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "ssm_param":
                ssm.delete_parameter(Name=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
