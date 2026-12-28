# Topic: NIST SP 800-88 Cryptographic Erase & Remote Device Disposal (SP 800-124r2 Sec 4.3.3 & 5.5)
# Keywords/Synonyms: Cryptographic Erase, NIST SP 800-88, KMS Key Destruction, Mobile Disposal Sanitization
# Cloud, Pillar & Subject: AWS | Zero Trust & Remote Architecture | Subject-01
# Linked Notes: Subject-01 -> Notes [9, 11, 12]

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
            "Sid": "NIST80088CryptographicEraseKMS",
            "Effect": "Allow",
            "Action": ["kms:CreateKey", "kms:ScheduleKeyDeletion", "kms:DescribeKey"],
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on Cryptographic Erase Guard")
    return True

def execute_cryptographic_erase(kms_client=None, use_degaussing_only=False, pending_days=7):
    if use_degaussing_only or not (7 <= pending_days <= 30):
        raise ValueError("NIST SP 800-124r2 Sec 5.5 Violation: Flash memory requires Cryptographic Erase (7-30d window)")
    kms = kms_client or boto3.client("kms", region_name=REGION)
    try:
        key = kms.create_key(Description="NIST SP 800-88 Mobile Container Encryption Key")
        key_id = key["KeyMetadata"]["KeyId"]
        CREATED_RESOURCES.append(("kms_key", key_id))
        resp = kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=pending_days)
        return {"key_id": key_id, "deletion_date": str(resp["DeletionDate"]), "method": "CRYPTOGRAPHIC_ERASE"}
    except ClientError as err:
        raise RuntimeError(f"Cryptographic Erase execution failed: {err.response['Error']['Code']}") from err

def cleanup_resources(kms_client=None):
    kms = kms_client or boto3.client("kms", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "kms_key":
                kms.schedule_key_deletion(KeyId=r_id, PendingWindowInDays=7)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
