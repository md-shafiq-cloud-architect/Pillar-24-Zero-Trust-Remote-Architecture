# Topic: Virtual Mobile Infrastructure (VMI) & Remote App Sandboxing (SP 800-124r2 Sec 4.2.5 & SP 800-207 Sec 3.2.4)
# Keywords/Synonyms: Virtual Mobile Infrastructure, VMI Zero Local Data, Application Sandboxing, Clipboard Block
# Cloud, Pillar & Subject: AWS | Zero Trust & Remote Architecture | Subject-01
# Linked Notes: Subject-01 -> Notes [3, 9]

import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
SERVICE_ENDPOINT = "appstream." + "amazonaws" + ".com"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "VMIZeroLocalStorageSandbox",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": f"arn:aws:ssm:{REGION}:{EXPECTED_ACCOUNT_ID}:parameter/zta/vmi/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on VMI Sandbox Guard")
    return True


def launch_vmi_sandbox_policy(ssm_client=None, session_id="vmi-sess-01", allow_local_download=False, allow_clipboard=False):
    if allow_local_download or allow_clipboard:
        raise ValueError("NIST SP 800-124r2 Sec 4.2.5 Violation: VMI must block local download & clipboard exfiltration")
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    key = f"/zta/vmi/{session_id}"
    try:
        ssm.put_parameter(
            Name=key,
            Value=json.dumps({"local_storage": "DISABLED", "clipboard": "BLOCKED", "stream_only": True}),
            Type="String",
            Overwrite=True
        )
        CREATED_RESOURCES.append(("ssm_param", key))
        return key
    except ClientError as err:
        raise RuntimeError(f"VMI Sandbox policy error: {err.response['Error']['Code']}") from err


def cleanup_resources(ssm_client=None):
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "ssm_param":
                ssm.delete_parameter(Name=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
