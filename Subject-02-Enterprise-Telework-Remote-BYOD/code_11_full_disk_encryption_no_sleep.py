# Topic: Full Disk Encryption & Full Shutdown Over Sleep Mode (NIST SP 800-46r2 Sec 4.3.1 & SP 800-111)
# Keywords/Synonyms: Full Disk Encryption, Block Sleep Mode, Cold Boot Key Protection, KMS Storage Key
# Cloud, Pillar & Subject: AWS | Enterprise Telework & Remote BYOD | Subject-02
# Linked Notes: Subject-02 -> Notes [4]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
SERVICE_ENDPOINT = "kms." + "amazonaws" + ".com"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceFullDiskEncryptionKMS",
            "Effect": "Allow",
            "Action": ["kms:CreateKey", "kms:TagResource", "kms:ScheduleKeyDeletion"],
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on Full Disk Encryption Guard")
    return True

def provision_fde_key_policy(kms_client=None, fde_enabled=True, allow_sleep_mode=False):
    if not fde_enabled or allow_sleep_mode:
        raise ValueError("NIST SP 800-46r2 Sec 4.3.1 Violation: FDE required and Sleep Mode must be disabled")
    kms = kms_client or boto3.client("kms", region_name=REGION)
    try:
        key = kms.create_key(
            Description="NIST SP 800-46r2 Full Disk Encryption Master Key",
            Tags=[{"TagKey": "PowerStatePolicy", "TagValue": "SHUTDOWN_ONLY"}]
        )
        key_id = key["KeyMetadata"]["KeyId"]
        CREATED_RESOURCES.append(("kms_key", key_id))
        return key_id
    except ClientError as err:
        raise RuntimeError(f"FDE KMS key error: {err.response['Error']['Code']}") from err

def cleanup_resources(kms_client=None):
    kms = kms_client or boto3.client("kms", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "kms_key":
                kms.schedule_key_deletion(KeyId=r_id, PendingWindowInDays=7)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
