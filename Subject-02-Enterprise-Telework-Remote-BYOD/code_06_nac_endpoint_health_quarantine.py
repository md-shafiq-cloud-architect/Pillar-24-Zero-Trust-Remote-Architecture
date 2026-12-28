# Topic: Network Access Control (NAC) Device Health & Patch Quarantine Gate (NIST SP 800-46r2 Sec 3.3.2)
# Keywords/Synonyms: Network Access Control, NAC Posture Check, Antimalware & Patch Verification, Quarantine
# Cloud, Pillar & Subject: AWS | Enterprise Telework & Remote BYOD | Subject-02
# Linked Notes: Subject-02 -> Notes [2, 3, 4]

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
            "Sid": "NACEndpointHealthAssessment",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": f"arn:aws:ssm:{REGION}:{EXPECTED_ACCOUNT_ID}:parameter/telework/nac/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on NAC Quarantine Gate")
    return True

def assess_nac_endpoint_health(ssm_client=None, host_id="pc-098765", antimalware_active=True, patches_current=True):
    if not antimalware_active or not patches_current:
        raise ValueError("NIST SP 800-46r2 Sec 3.3.2 Violation: Unpatched or unprotected host routed to Quarantine")
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    key = f"/telework/nac/{host_id}"
    try:
        ssm.put_parameter(
            Name=key,
            Value=json.dumps({"host_id": host_id, "antimalware": True, "patches": True, "zone": "AUTHORIZED"}),
            Type="String",
            Overwrite=True
        )
        CREATED_RESOURCES.append(("ssm_param", key))
        return {"host_id": host_id, "nac_decision": "PERMIT"}
    except ClientError as err:
        raise RuntimeError(f"NAC assessment storage error: {err.response['Error']['Code']}") from err

def cleanup_resources(ssm_client=None):
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "ssm_param":
                ssm.delete_parameter(Name=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
