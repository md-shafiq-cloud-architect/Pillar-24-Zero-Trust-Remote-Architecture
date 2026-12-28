# Topic: Thick Remote Client Hardcoded DNS & VPN Gateway Pinning (NIST SP 800-46r2 Sec 3.4)
# Keywords/Synonyms: Thick Client Security, Hardcoded DNS, VPN Gateway IP Pinning, Anti-DNS Spoofing
# Cloud, Pillar & Subject: AWS | Enterprise Telework & Remote BYOD | Subject-02
# Linked Notes: Subject-02 -> Notes [3]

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
            "Sid": "ThickClientPinnedGatewayConfig",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": f"arn:aws:ssm:{REGION}:{EXPECTED_ACCOUNT_ID}:parameter/telework/client/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on Thick Client Lock")
    return True

def enforce_thick_client_pinning(ssm_client=None, gateway_ip="198.51.100.46", internal_dns="10.46.0.2", allow_public_dns=False):
    if allow_public_dns or not gateway_ip or not internal_dns.startswith("10."):
        raise ValueError("NIST SP 800-46r2 Sec 3.4 Violation: Thick client must pin enterprise DNS and gateway IP")
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    key = "/telework/client/thick-profile"
    try:
        ssm.put_parameter(
            Name=key,
            Value=json.dumps({"gateway_ip": gateway_ip, "dns": internal_dns, "tunnel_all_traffic": True}),
            Type="String",
            Overwrite=True
        )
        CREATED_RESOURCES.append(("ssm_param", key))
        return key
    except ClientError as err:
        raise RuntimeError(f"Thick client config error: {err.response['Error']['Code']}") from err

def cleanup_resources(ssm_client=None):
    ssm = ssm_client or boto3.client("ssm", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "ssm_param":
                ssm.delete_parameter(Name=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
