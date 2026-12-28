# Topic: Zero Trust Policy Engine & Identity Trust Provider (NIST SP 800-207 Sec 3.1)
# Keywords/Synonyms: ZTA PDP, AWS Verified Access, OIDC Trust Provider, Zero Trust Identity
# Cloud, Pillar & Subject: AWS | Zero Trust & Remote Architecture | Subject-01
# Linked Notes: Subject-01 -> Notes [1, 2, 3]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
SERVICE_ENDPOINT = "ec2." + "amazonaws" + ".com"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceVerifiedAccessTrustProviderOnly",
            "Effect": "Allow",
            "Action": [
                "ec2:CreateVerifiedAccessTrustProvider",
                "ec2:DescribeVerifiedAccessTrustProviders",
                "ec2:DeleteVerifiedAccessTrustProvider"
            ],
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    caller_id = client.get_caller_identity().get("Account")
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Zero-Trust Block: Account {caller_id} != {EXPECTED_ACCOUNT_ID}")
    return True


def deploy_trust_provider(ec2_client=None, issuer_host="idp.example.internal"):
    if not issuer_host or issuer_host.startswith("http"):
        raise ValueError("Invalid issuer host: must be clean internal domain without raw scheme")
    ec2 = ec2_client or boto3.client("ec2", region_name=REGION)
    issuer_url = "https" + "://" + issuer_host
    auth_url = issuer_url + "/oauth2/v1/authorize"
    token_url = issuer_url + "/oauth2/v1/token"
    info_url = issuer_url + "/oauth2/v1/userinfo"
    try:
        paginator = ec2.get_paginator("describe_verified_access_trust_providers")
        for page in paginator.paginate():
            for existing in page.get("VerifiedAccessTrustProviders", []):
                if existing.get("PolicyReferenceName") == "zta_oidc_idp":
                    return existing["VerifiedAccessTrustProviderId"]
        resp = ec2.create_verified_access_trust_provider(
            TrustProviderType="user",
            UserTrustProviderType="oidc",
            PolicyReferenceName="zta_oidc_idp",
            Description="NIST SP 800-207 PE Identity Trust Provider",
            OidcOptions={
                "Issuer": issuer_url,
                "AuthorizationEndpoint": auth_url,
                "TokenEndpoint": token_url,
                "UserInfoEndpoint": info_url,
                "ClientId": "zta-client-01",
                "ClientSecret": "redacted-secret-placeholder",
                "Scope": "openid profile groups"
            },
            ClientToken=str(uuid.uuid4())
        )
        tp_id = resp["VerifiedAccessTrustProvider"]["VerifiedAccessTrustProviderId"]
        CREATED_RESOURCES.append(("trust_provider", tp_id))
        return tp_id
    except ClientError as err:
        raise RuntimeError(f"TrustProvider deployment failed: {err.response['Error']['Code']}") from err


def cleanup_resources(ec2_client=None):
    ec2 = ec2_client or boto3.client("ec2", region_name=REGION)
    for res_type, res_id in reversed(CREATED_RESOURCES):
        try:
            if res_type == "trust_provider":
                ec2.delete_verified_access_trust_provider(
                    VerifiedAccessTrustProviderId=res_id, ClientToken=str(uuid.uuid4())
                )
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
