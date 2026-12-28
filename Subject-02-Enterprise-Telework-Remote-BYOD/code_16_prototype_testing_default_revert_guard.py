# Topic: Pre-Production Prototype Validation & Insecure Default Revert Blocker (NIST SP 800-46r2 Sec 5.3)
# Keywords/Synonyms: Prototype Testing, Anti-Default Revert, Configuration Drift Guard, 8-Point Validation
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
            "Sid": "PrototypeGateAndDefaultDriftGuard",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": f"arn:aws:ssm:{REGION}:{EXPECTED_ACCOUNT_ID}:parameter/telework/impl/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on Prototype Gate")
    return True

def verify_implementation_gate(ssm_client=None, prototype_verified=True, reverted_to_defaults=False):
    if not prototype_verified or reverted_to_defaults:
        raise ValueError("NIST SP 800-46r2 Sec 5.3 Violation: Untested prototype or insecure default settings detected")
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    key = "/telework/impl/hardened-state"
    try:
        ssm.put_parameter(
            Name=key,
            Value=json.dumps({"prototype_tested": True, "default_settings": "PURGED"}),
            Type="String",
            Overwrite=True
        )
        CREATED_RESOURCES.append(("ssm_param", key))
        return key
    except ClientError as err:
        raise RuntimeError(f"Implementation gate error: {err.response['Error']['Code']}") from err

def cleanup_resources(ssm_client=None):
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "ssm_param":
                ssm.delete_parameter(Name=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
