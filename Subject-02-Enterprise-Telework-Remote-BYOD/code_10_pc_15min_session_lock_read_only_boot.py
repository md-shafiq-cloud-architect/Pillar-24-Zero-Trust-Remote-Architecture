# Topic: Telework PC 15-Minute Session Locking & Read-Only Bootable Media (NIST SP 800-46r2 Sec 4.1)
# Keywords/Synonyms: 15 Minute Session Locking, Read-Only Bootable OS, Physical Cable Lock, Anti-Shoulder Surfing
# Cloud, Pillar & Subject: AWS | Enterprise Telework & Remote BYOD | Subject-02
# Linked Notes: Subject-02 -> Notes [4]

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
            "Sid": "Enforce15MinSessionLockAndReadOnlyMedia",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": f"arn:aws:ssm:{REGION}:{EXPECTED_ACCOUNT_ID}:parameter/telework/pc-lock/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on PC Session Lock Guard")
    return True

def enforce_pc_lock_and_boot_media(ssm_client=None, idle_lock_minutes=15, writable_usb_boot=False):
    if idle_lock_minutes > 15 or writable_usb_boot:
        raise ValueError("NIST SP 800-46r2 Sec 4.1 Violation: PC lock >15m or writable boot media prohibited")
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    key = "/telework/pc-lock/policy-01"
    try:
        ssm.put_parameter(
            Name=key,
            Value=json.dumps({"idle_lock_min": idle_lock_minutes, "boot_media": "READ_ONLY"}),
            Type="String",
            Overwrite=True
        )
        CREATED_RESOURCES.append(("ssm_param", key))
        return key
    except ClientError as err:
        raise RuntimeError(f"PC session lock error: {err.response['Error']['Code']}") from err

def cleanup_resources(ssm_client=None):
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "ssm_param":
                ssm.delete_parameter(Name=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
