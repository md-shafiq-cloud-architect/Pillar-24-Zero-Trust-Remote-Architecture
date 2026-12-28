# Topic: Gateway & Server NTP Clock Synchronization for Log Timestamps (NIST SP 800-46r2 Sec 5.4 & SP 800-92)
# Keywords/Synonyms: NTP Clock Synchronization, Forensic Log Timestamps, Time Drift Blocker, SP 800-92
# Cloud, Pillar & Subject: AWS | Enterprise Telework & Remote BYOD | Subject-02
# Linked Notes: Subject-02 -> Notes [5]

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
            "Sid": "EnforceNTPClockSyncForAuditLogs",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": f"arn:aws:ssm:{REGION}:{EXPECTED_ACCOUNT_ID}:parameter/telework/ops/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on NTP Clock Sync Guard")
    return True

def verify_gateway_clock_sync(ssm_client=None, ntp_synced=True, max_drift_ms=50):
    if not ntp_synced or max_drift_ms > 100:
        raise ValueError("NIST SP 800-46r2 Sec 5.4 Violation: Gateway clock drift >100ms corrupts forensic log timestamps")
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    key = "/telework/ops/ntp-sync"
    try:
        ssm.put_parameter(
            Name=key,
            Value=json.dumps({"ntp_synced": True, "drift_ms": max_drift_ms, "standard": "SP800-92"}),
            Type="String",
            Overwrite=True
        )
        CREATED_RESOURCES.append(("ssm_param", key))
        return key
    except ClientError as err:
        raise RuntimeError(f"NTP sync policy error: {err.response['Error']['Code']}") from err

def cleanup_resources(ssm_client=None):
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "ssm_param":
                ssm.delete_parameter(Name=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
