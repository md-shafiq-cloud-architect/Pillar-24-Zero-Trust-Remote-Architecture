# Topic: BYOD Bare-Metal Hypervisor vs Hosted OS VM Isolation (NIST SP 800-46r2 Sec 4.3.2 & SP 800-125)
# Keywords/Synonyms: Bare-Metal Type 1 Hypervisor, Hosted OS Keylogger Risk, BYOD VM Image Isolation
# Cloud, Pillar & Subject: AWS | Enterprise Telework & Remote BYOD | Subject-02
# Linked Notes: Subject-02 -> Notes [4]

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
            "Sid": "EnforceType1BareMetalHypervisor",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": f"arn:aws:ssm:{REGION}:{EXPECTED_ACCOUNT_ID}:parameter/telework/vm/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on Hypervisor Guard")
    return True

def validate_byod_hypervisor_type(ssm_client=None, hypervisor_type="TYPE_1_BARE_METAL", host_os_trusted=False):
    if hypervisor_type != "TYPE_1_BARE_METAL" and not host_os_trusted:
        raise ValueError("NIST SP 800-46r2 Sec 4.3.2 Violation: Untrusted BYOD requires Type-1 Bare-Metal Hypervisor")
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    key = "/telework/vm/hypervisor-policy"
    try:
        ssm.put_parameter(
            Name=key,
            Value=json.dumps({"hypervisor": hypervisor_type, "isolated_vm_image": True}),
            Type="String",
            Overwrite=True
        )
        CREATED_RESOURCES.append(("ssm_param", key))
        return key
    except ClientError as err:
        raise RuntimeError(f"Hypervisor policy error: {err.response['Error']['Code']}") from err

def cleanup_resources(ssm_client=None):
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "ssm_param":
                ssm.delete_parameter(Name=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
