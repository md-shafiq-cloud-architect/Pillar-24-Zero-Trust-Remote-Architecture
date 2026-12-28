# Topic: Supply-Chain FIPS 140-3 Hardware Attestation & Lock-Screen Guard (SP 800-124r2 Sec 3.1.3, 3.1.10 & 4.3.4)
# Keywords/Synonyms: FIPS 140-3 CMVP, Supply Chain Security, Hardware Keystore, Lock Screen Timeout
# Cloud, Pillar & Subject: AWS | Zero Trust & Remote Architecture | Subject-24
# Linked Notes: Subject-24 -> Notes [8, 9]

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
            "Sid": "HardwareFIPSAndLockScreenPolicy",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": f"arn:aws:ssm:{REGION}:{EXPECTED_ACCOUNT_ID}:parameter/zta/hw/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on Hardware FIPS Guard")
    return True


def verify_hardware_and_lockscreen(ssm_client=None, cmvp_validated=True, idle_timeout_sec=120, show_lock_notif=False):
    if not cmvp_validated or idle_timeout_sec > 300 or show_lock_notif:
        raise ValueError("NIST SP 800-124r2 Sec 3.1.3/3.1.10 Violation: Non-FIPS hardware or weak lock screen")
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    key = "/zta/hw/baseline-01"
    try:
        ssm.put_parameter(
            Name=key,
            Value=json.dumps({"cmvp": True, "timeout_sec": idle_timeout_sec, "hide_notifications": True}),
            Type="String",
            Overwrite=True
        )
        CREATED_RESOURCES.append(("ssm_param", key))
        return key
    except ClientError as err:
        raise RuntimeError(f"Hardware baseline error: {err.response['Error']['Code']}") from err


def cleanup_resources(ssm_client=None):
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "ssm_param":
                ssm.delete_parameter(Name=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
