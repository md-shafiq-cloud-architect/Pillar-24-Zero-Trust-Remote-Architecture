# Topic: Selective BYOD Enterprise Data Scrubbing Without Personal Wipe (NIST SP 800-46r2 Sec 5.5)
# Keywords/Synonyms: Selective Data Scrubbing, BYOD Container Wipe, Personal Data Preservation, MDM Offboarding
# Cloud, Pillar & Subject: AWS | Enterprise Telework & Remote BYOD | Subject-02
# Linked Notes: Subject-02 -> Notes [4, 5]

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
            "Sid": "SelectiveBYODContainerScrubbingOnly",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": f"arn:aws:ssm:{REGION}:{EXPECTED_ACCOUNT_ID}:parameter/telework/scrub/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on BYOD Selective Scrubbing Guard")
    return True

def execute_selective_byod_scrub(ssm_client=None, device_id="byod-7788", wipe_personal_partition=False):
    if wipe_personal_partition:
        raise ValueError("NIST SP 800-46r2 Sec 5.5 Violation: BYOD offboarding must scrub enterprise container only")
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    key = f"/telework/scrub/{device_id}"
    try:
        ssm.put_parameter(
            Name=key,
            Value=json.dumps({"device_id": device_id, "enterprise_data": "SCRUBBED", "personal_data": "PRESERVED"}),
            Type="String",
            Overwrite=True
        )
        CREATED_RESOURCES.append(("ssm_param", key))
        return {"device_id": device_id, "action": "SELECTIVE_CONTAINER_SCRUB"}
    except ClientError as err:
        raise RuntimeError(f"Selective scrub error: {err.response['Error']['Code']}") from err

def cleanup_resources(ssm_client=None):
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "ssm_param":
                ssm.delete_parameter(Name=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
