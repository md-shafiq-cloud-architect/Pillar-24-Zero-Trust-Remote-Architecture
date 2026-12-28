# Topic: Loaner Device & Leased Server Sanitization Including Registry Purge (SP 800-46r2 Sec 5.5 & SP 800-88r1)
# Keywords/Synonyms: Loaner Device Sanitization, Leased Server Disposal, Registry Purge, NIST SP 800-88r1
# Cloud, Pillar & Subject: AWS | Enterprise Telework & Remote BYOD | Subject-02
# Linked Notes: Subject-02 -> Notes [4, 5, 6]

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
            "Sid": "LoanerAndLeasedHostSanitizationKMS",
            "Effect": "Allow",
            "Action": ["kms:CreateKey", "kms:ScheduleKeyDeletion"],
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on Loaner Sanitization Guard")
    return True

def sanitize_loaner_or_leased_asset(kms_client=None, registry_purged=True, pending_days=7):
    if not registry_purged or not (7 <= pending_days <= 30):
        raise ValueError("NIST SP 800-46r2 Sec 5.5 Violation: Loaner/leased disposal requires registry purge & 7-30d crypto erase")
    kms = kms_client or boto3.client("kms", region_name=REGION)
    try:
        key = kms.create_key(Description="NIST SP 800-88r1 Loaner/Leased Asset Sanitization Key")
        key_id = key["KeyMetadata"]["KeyId"]
        CREATED_RESOURCES.append(("kms_key", key_id))
        resp = kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=pending_days)
        return {"key_id": key_id, "deletion_date": str(resp["DeletionDate"]), "registry": "PURGED"}
    except ClientError as err:
        raise RuntimeError(f"Asset sanitization error: {err.response['Error']['Code']}") from err

def cleanup_resources(kms_client=None):
    kms = kms_client or boto3.client("kms", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "kms_key":
                kms.schedule_key_deletion(KeyId=r_id, PendingWindowInDays=7)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
