# Topic: Telework PC Multi-Policy Personal Firewall & Pre-Travel Patching (NIST SP 800-46r2 Sec 4.1 & SP 800-40r4)
# Keywords/Synonyms: Personal Firewall Multi-Policy, Pre-Travel OS Patching, Limited User Privilege
# Cloud, Pillar & Subject: AWS | Enterprise Telework & Remote BYOD | Subject-02
# Linked Notes: Subject-02 -> Notes [3, 4, 6]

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
            "Sid": "TeleworkPCFirewallAndPatchBaseline",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": f"arn:aws:ssm:{REGION}:{EXPECTED_ACCOUNT_ID}:parameter/telework/pc/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on Telework PC Guard")
    return True

def verify_telework_pc_baseline(ssm_client=None, multi_policy_fw=True, pre_travel_patched=True, daily_admin_login=False):
    if not multi_policy_fw or not pre_travel_patched or daily_admin_login:
        raise ValueError("NIST SP 800-46r2 Sec 4.1 Violation: PC requires multi-policy firewall, patches, and non-admin daily user")
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    key = "/telework/pc/hardening-baseline"
    try:
        ssm.put_parameter(
            Name=key,
            Value=json.dumps({"firewall": "MULTI_POLICY", "patched": True, "daily_privilege": "LIMITED_USER"}),
            Type="String",
            Overwrite=True
        )
        CREATED_RESOURCES.append(("ssm_param", key))
        return key
    except ClientError as err:
        raise RuntimeError(f"PC baseline error: {err.response['Error']['Code']}") from err

def cleanup_resources(ssm_client=None):
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "ssm_param":
                ssm.delete_parameter(Name=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
