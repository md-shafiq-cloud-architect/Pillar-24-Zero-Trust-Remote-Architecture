# Topic: Tamper-Proof ZTA Telemetry Vault & TLS 1.3 Metadata Audit (SP 800-207 Sec 5.5 & SP 1800-37)
# Keywords/Synonyms: S3 Object Lock Compliance, ZTA Log Protection, TLS 1.3 Visibility Metadata
# Cloud, Pillar & Subject: AWS | Zero Trust & Remote Architecture | Subject-01
# Linked Notes: Subject-01 -> Notes [4, 13]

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
            "Sid": "ImmutableTelemetryVaultWriteOnly",
            "Effect": "Allow",
            "Action": ["s3:CreateBucket", "s3:PutBucketVersioning", "s3:PutObjectLockConfiguration"],
            "Resource": f"arn:aws:s3:::zta-telemetry-vault-{EXPECTED_ACCOUNT_ID}",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        },
        {
            "Sid": "DenyLogDeletionOrTampering",
            "Effect": "Deny",
            "Action": ["s3:DeleteObject", "s3:DeleteObjectVersion", "s3:BypassGovernanceRetention"],
            "Resource": f"arn:aws:s3:::zta-telemetry-vault-{EXPECTED_ACCOUNT_ID}/*"
        }
    ]
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on Telemetry Vault Guard")
    return True


def create_immutable_telemetry_vault(s3_client=None, retention_days=365, object_lock=True):
    if not object_lock or retention_days < 90:
        raise ValueError("NIST SP 800-207 Sec 5.5 Violation: Telemetry vault requires Object Lock >= 90 days")
    s3 = s3_client or boto3.client("s3", region_name=REGION)
    bucket_name = f"zta-telemetry-vault-{EXPECTED_ACCOUNT_ID}"
    try:
        s3.create_bucket(Bucket=bucket_name, ObjectLockEnabledForBucket=True)
        CREATED_RESOURCES.append(("s3_bucket", bucket_name))
        s3.put_object_lock_configuration(
            Bucket=bucket_name,
            ObjectLockConfiguration={
                "ObjectLockEnabled": "Enabled",
                "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": retention_days}}
            }
        )
        return bucket_name
    except ClientError as err:
        raise RuntimeError(f"Telemetry vault creation error: {err.response['Error']['Code']}") from err


def cleanup_resources(s3_client=None):
    s3 = s3_client or boto3.client("s3", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "s3_bucket":
                s3.delete_bucket(Bucket=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
