# Topic: Telework System Security Plan (SSP) Five Pillars & Incident Plan (NIST SP 800-46r2 Sec 5.2 & SP 800-61r2)
# Keywords/Synonyms: System Security Plan, Five Architecture Pillars, Incident Response Plan, SP 800-64r2
# Cloud, Pillar & Subject: AWS | Enterprise Telework & Remote BYOD | Subject-02
# Linked Notes: Subject-02 -> Notes [5, 6]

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
            "Sid": "EnforceTeleworkSSPDesignPillars",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": f"arn:aws:ssm:{REGION}:{EXPECTED_ACCOUNT_ID}:parameter/telework/ssp/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on SSP Design Guard")
    return True

def validate_telework_ssp_design(ssm_client=None, pillars=None, incident_plan_ready=True):
    required = {"Architecture", "Authentication", "Cryptography", "AccessControl", "EndpointSecurity"}
    provided = set(pillars or required)
    if not required.issubset(provided) or not incident_plan_ready:
        raise ValueError("NIST SP 800-46r2 Sec 5.2 Violation: SSP missing 5 design pillars or SP 800-61r2 incident plan")
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    key = "/telework/ssp/design-attestation"
    try:
        ssm.put_parameter(
            Name=key,
            Value=json.dumps({"pillars": sorted(list(required)), "incident_plan": "SP800-61r2"}),
            Type="String",
            Overwrite=True
        )
        CREATED_RESOURCES.append(("ssm_param", key))
        return key
    except ClientError as err:
        raise RuntimeError(f"SSP attestation error: {err.response['Error']['Code']}") from err

def cleanup_resources(ssm_client=None):
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "ssm_param":
                ssm.delete_parameter(Name=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
