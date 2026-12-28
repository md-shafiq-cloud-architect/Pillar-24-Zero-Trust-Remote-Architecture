# Topic: Mandatory Encrypted Local & Remote Telework Backups (NIST SP 800-46r2 Sec 4.3.3)
# Keywords/Synonyms: Encrypted Backup Vault, S3 SSE-KMS Enforcement, Unencrypted Backup Blocker
# Cloud, Pillar & Subject: AWS | Enterprise Telework & Remote BYOD | Subject-02
# Linked Notes: Subject-02 -> Notes [4]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
SERVICE_ENDPOINT = "s3." + "amazonaws" + ".com"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceEncryptedTeleworkBackupBucket",
            "Effect": "Allow",
            "Action": ["s3:CreateBucket", "s3:PutBucketEncryption", "s3:DeleteBucket"],
            "Resource": f"arn:aws:s3:::telework-encrypted-backup-{EXPECTED_ACCOUNT_ID}",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on Encrypted Backup Guard")
    return True

def create_encrypted_backup_vault(s3_client=None, encrypt_backup=True):
    if not encrypt_backup:
        raise ValueError("NIST SP 800-46r2 Sec 4.3.3 Violation: Telework backups must be encrypted identically to source data")
    s3 = s3_client or boto3.client("s3", region_name=REGION)
    bucket = f"telework-encrypted-backup-{EXPECTED_ACCOUNT_ID}"
    try:
        s3.create_bucket(Bucket=bucket)
        CREATED_RESOURCES.append(("s3_bucket", bucket))
        s3.put_bucket_encryption(
            Bucket=bucket,
            ServerSideEncryptionConfiguration={
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]
            }
        )
        return bucket
    except ClientError as err:
        raise RuntimeError(f"Backup vault error: {err.response['Error']['Code']}") from err

def cleanup_resources(s3_client=None):
    s3 = s3_client or boto3.client("s3", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "s3_bucket":
                s3.delete_bucket(Bucket=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
