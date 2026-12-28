# Topic: Mobile Device Posture & Root/Jailbreak Quarantine Guard (NIST SP 800-124r2 Sec 3.1.7 & 4.2.1)
# Keywords/Synonyms: Mobile Root Detection, Jailbreak Quarantine, Device Posture, SSM Compliance
# Cloud, Pillar & Subject: AWS | Zero Trust & Remote Architecture | Subject-01
# Linked Notes: Subject-01 -> Notes [7, 8, 9]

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
            "Sid": "MobilePostureComplianceLock",
            "Effect": "Allow",
            "Action": ["ssm:PutComplianceItems", "ssm:ListComplianceItems", "ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on Mobile Posture Guard")
    return True


def enforce_mobile_device_posture(ssm_client=None, device_id="mi-0123456789abcdef0", is_rooted=False, os_patched=True):
    if is_rooted or not os_patched:
        raise ValueError("NIST SP 800-124r2 Sec 3.1.7 Violation: Rooted/Jailbroken or unpatched device quarantined")
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    param_name = f"/zta/mobile/posture/{device_id}"
    try:
        ssm.put_parameter(
            Name=param_name,
            Value=json.dumps({"device_id": device_id, "rooted": False, "status": "COMPLIANT"}),
            Type="String",
            Overwrite=True
        )
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return {"device_id": device_id, "posture": "TRUSTED"}
    except ClientError as err:
        raise RuntimeError(f"Mobile posture update failed: {err.response['Error']['Code']}") from err


def cleanup_resources(ssm_client=None):
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "ssm_param":
                ssm.delete_parameter(Name=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
