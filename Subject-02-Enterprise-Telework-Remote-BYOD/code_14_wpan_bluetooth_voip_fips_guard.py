# Topic: WPAN Bluetooth Auto-Disable & FIPS 140-3 VoIP Encryption (NIST SP 800-46r2 Sec 5.1.3 & SP 800-121r1)
# Keywords/Synonyms: WPAN Bluetooth Security, FIPS 140-3 VoIP Encryption, Cordless Eavesdropping Blocker
# Cloud, Pillar & Subject: AWS | Enterprise Telework & Remote BYOD | Subject-02
# Linked Notes: Subject-02 -> Notes [4, 5, 6]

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
            "Sid": "EnforceWPANAndVoIPSecurity",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": f"arn:aws:ssm:{REGION}:{EXPECTED_ACCOUNT_ID}:parameter/telework/comms/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on WPAN/VoIP Guard")
    return True

def enforce_wpan_and_voip_policy(ssm_client=None, bluetooth_idle_off=True, voip_fips140=True):
    if not bluetooth_idle_off or not voip_fips140:
        raise ValueError("NIST SP 800-46r2 Sec 5.1.3 Violation: WPAN/Bluetooth must disable when idle and VoIP requires FIPS 140")
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    key = "/telework/comms/wpan-voip"
    try:
        ssm.put_parameter(
            Name=key,
            Value=json.dumps({"bluetooth_auto_off": True, "voip_encryption": "FIPS-140-3"}),
            Type="String",
            Overwrite=True
        )
        CREATED_RESOURCES.append(("ssm_param", key))
        return key
    except ClientError as err:
        raise RuntimeError(f"WPAN/VoIP policy error: {err.response['Error']['Code']}") from err

def cleanup_resources(ssm_client=None):
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "ssm_param":
                ssm.delete_parameter(Name=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
