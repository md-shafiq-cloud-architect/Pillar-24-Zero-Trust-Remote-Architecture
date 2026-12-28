# Topic: Dynamic Cedar Policy Engine Decision Point (NIST SP 800-207 Sec 3.1.1 & 3.3)
# Keywords/Synonyms: Amazon Verified Permissions, Cedar Policy, Dynamic PDP, Least Privilege
# Cloud, Pillar & Subject: AWS | Zero Trust & Remote Architecture | Subject-01
# Linked Notes: Subject-01 -> Notes [2, 3, 5]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
SERVICE_ENDPOINT = "verifiedpermissions." + "amazonaws" + ".com"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "VerifiedPermissionsPolicyStoreGuard",
            "Effect": "Allow",
            "Action": [
                "verifiedpermissions:CreatePolicyStore",
                "verifiedpermissions:CreatePolicy",
                "verifiedpermissions:IsAuthorized",
                "verifiedpermissions:DeletePolicyStore"
            ],
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock verification failed for Verified Permissions")
    return True


def evaluate_zero_trust_decision(avp_client=None, mfa_verified=True, device_compliant=True):
    if not mfa_verified or not device_compliant:
        raise ValueError("Zero-Trust Policy Deny: Missing MFA or non-compliant device posture")
    avp = avp_client or boto3.client("verifiedpermissions", region_name=REGION)
    cedar_rule = (
        'permit(principal == ZTA::User::"alice", action == ZTA::Action::"ReadVault", '
        'resource == ZTA::Doc::"fin-01") when { context.mfa == true && context.compliant == true };'
    )
    try:
        store = avp.create_policy_store(
            validationSettings={"mode": "STRICT"}, description="NIST 800-207 Policy Engine"
        )
        store_id = store["policyStoreId"]
        CREATED_RESOURCES.append(("policy_store", store_id))
        avp.create_policy(
            policyStoreId=store_id,
            definition={"static": {"description": "Per-session least privilege", "statement": cedar_rule}}
        )
        decision = avp.is_authorized(
            policyStoreId=store_id,
            principal={"entityType": "ZTA::User", "entityId": "alice"},
            action={"actionType": "ZTA::Action", "actionId": "ReadVault"},
            resource={"entityType": "ZTA::Doc", "entityId": "fin-01"},
            context={"contextMap": {"mfa": {"boolean": mfa_verified}, "compliant": {"boolean": device_compliant}}}
        )
        if decision.get("decision") != "ALLOW":
            raise PermissionError("PDP Decision Engine explicitly denied access")
        return store_id
    except ClientError as err:
        raise RuntimeError(f"AVP Policy Engine error: {err.response['Error']['Code']}") from err


def cleanup_resources(avp_client=None):
    avp = avp_client or boto3.client("verifiedpermissions", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "policy_store":
                avp.delete_policy_store(policyStoreId=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
