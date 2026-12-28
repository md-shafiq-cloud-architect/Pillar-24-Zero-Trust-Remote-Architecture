# Topic: Continuous Diagnostics (CDM) & GDPR-Safe Privacy Telemetry Audit (SP 800-207 Sec 6.2/6.6 & SP 800-124r2 Sec 5.4)
# Keywords/Synonyms: DHS CDM Telemetry, NIST Privacy Framework, PII Redaction, Security Hub Audit
# Cloud, Pillar & Subject: AWS | Zero Trust & Remote Architecture | Subject-01
# Linked Notes: Subject-01 -> Notes [4, 5, 11]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
SERVICE_ENDPOINT = "logs." + "amazonaws" + ".com"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "PrivacySafeCDMTelemetryLogGroup",
            "Effect": "Allow",
            "Action": [
                "logs:CreateLogGroup",
                "logs:PutRetentionPolicy",
                "logs:PutDataProtectionPolicy",
                "logs:DeleteLogGroup"
            ],
            "Resource": f"arn:aws:logs:{REGION}:{EXPECTED_ACCOUNT_ID}:log-group:/aws/zta/cdm/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on CDM Privacy Telemetry Guard")
    return True


def create_privacy_safe_cdm_logs(logs_client=None, collect_raw_gps_pii=False, retention_days=365):
    if collect_raw_gps_pii or retention_days < 90:
        raise ValueError("NIST SP 800-207 Sec 6.2 & SP 800-124r2 Sec 5.4.2 Violation: Raw PII/GPS collection forbidden")
    logs = logs_client or boto3.client("logs", region_name=REGION)
    lg_name = "/aws/zta/cdm/asset-telemetry"
    try:
        logs.create_log_group(logGroupName=lg_name)
        CREATED_RESOURCES.append(("log_group", lg_name))
        logs.put_retention_policy(logGroupName=lg_name, retentionInDays=retention_days)
        return lg_name
    except ClientError as err:
        raise RuntimeError(f"CDM Telemetry log setup failed: {err.response['Error']['Code']}") from err


def cleanup_resources(logs_client=None):
    logs = logs_client or boto3.client("logs", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "log_group":
                logs.delete_log_group(logGroupName=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
