# Topic: BYOD vs COPE Deployment Profile & Personal Sync Leakage Blocker (SP 800-124r2 Sec 3.1.12, 5.1.3 & 5.3.4.1)
# Keywords/Synonyms: BYOD Container, COPE Profile, Personal Email Sync Blocker, Shadow IT Prevention
# Cloud, Pillar & Subject: AWS | Zero Trust & Remote Architecture | Subject-24
# Linked Notes: Subject-24 -> Notes [8, 10, 11]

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
            "Sid": "EnforceBYODCOPEContainerIsolation",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": f"arn:aws:ssm:{REGION}:{EXPECTED_ACCOUNT_ID}:parameter/zta/profile/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on BYOD/COPE Profile Guard")
    return True


def configure_mobility_profile(ssm_client=None, mode="BYOD", allow_personal_email=False, allow_usb_sync=False):
    if mode not in ("GFE", "COPE", "BYOD", "CYOD") or allow_personal_email or allow_usb_sync:
        raise ValueError("NIST SP 800-124r2 Sec 5.3.4.1 Violation: Personal email or USB sync forbidden")
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    key = f"/zta/profile/{mode.lower()}"
    try:
        ssm.put_parameter(
            Name=key,
            Value=json.dumps({"mode": mode, "work_container_only": True, "personal_sync": "BLOCKED"}),
            Type="String",
            Overwrite=True
        )
        CREATED_RESOURCES.append(("ssm_param", key))
        return key
    except ClientError as err:
        raise RuntimeError(f"Mobility profile error: {err.response['Error']['Code']}") from err


def cleanup_resources(ssm_client=None):
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "ssm_param":
                ssm.delete_parameter(Name=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
