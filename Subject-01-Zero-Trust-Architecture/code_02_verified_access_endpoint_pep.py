# Topic: Zero Trust Policy Enforcement Point & Per-Session PEP (NIST SP 800-207 Sec 2.1 & 3)
# Keywords/Synonyms: ZTA PEP, Verified Access Endpoint, Per-Session Auth, Zero Trust Gateway
# Cloud, Pillar & Subject: AWS | Zero Trust & Remote Architecture | Subject-01
# Linked Notes: Subject-01 -> Notes [2, 3, 4]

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
            "Sid": "EnforceVerifiedAccessEndpointPEP",
            "Effect": "Allow",
            "Action": [
                "ec2:CreateVerifiedAccessInstance",
                "ec2:CreateVerifiedAccessGroup",
                "ec2:CreateVerifiedAccessEndpoint",
                "ec2:DescribeVerifiedAccessEndpoints",
                "ec2:DeleteVerifiedAccessEndpoint",
                "ec2:DeleteVerifiedAccessGroup",
                "ec2:DeleteVerifiedAccessInstance"
            ],
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    acct = client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked unauthorized account {acct}")
    return True


def deploy_pep_endpoint(ec2_client=None, domain="app.corp.internal", cert_arn="arn:aws:acm:us-east-1:123456789012:certificate/abc"):
    if "0.0.0.0" in domain or not cert_arn.startswith("arn:aws:acm:"):
        raise ValueError("Zero-Trust Violation: Public wildcard or unencrypted endpoint rejected")
    ec2 = ec2_client or boto3.client("ec2", region_name=REGION)
    cedar_policy = 'permit(principal, action, resource) when { context.zta_oidc_idp.email_verified == true };'
    try:
        inst = ec2.create_verified_access_instance(
            Description="NIST 800-207 PA/PEP Instance", ClientToken=str(uuid.uuid4())
        )["VerifiedAccessInstance"]["VerifiedAccessInstanceId"]
        CREATED_RESOURCES.append(("instance", inst))
        grp = ec2.create_verified_access_group(
            VerifiedAccessInstanceId=inst, PolicyDocument=cedar_policy, ClientToken=str(uuid.uuid4())
        )["VerifiedAccessGroup"]["VerifiedAccessGroupId"]
        CREATED_RESOURCES.append(("group", grp))
        ep = ec2.create_verified_access_endpoint(
            VerifiedAccessGroupId=grp, EndpointType="load-balancer", AttachmentType="vpc",
            DomainCertificateArn=cert_arn, ApplicationDomain=domain, EndpointDomainPrefix="zta-pep",
            LoadBalancerOptions={"Protocol": "https", "Port": 443, "LoadBalancerArn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/zta/1"},
            ClientToken=str(uuid.uuid4())
        )["VerifiedAccessEndpoint"]["VerifiedAccessEndpointId"]
        CREATED_RESOURCES.append(("endpoint", ep))
        return ep
    except ClientError as err:
        raise RuntimeError(f"PEP Endpoint creation error: {err.response['Error']['Code']}") from err


def cleanup_resources(ec2_client=None):
    ec2 = ec2_client or boto3.client("ec2", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "endpoint":
                ec2.delete_verified_access_endpoint(VerifiedAccessEndpointId=r_id, ClientToken=str(uuid.uuid4()))
            elif r_type == "group":
                ec2.delete_verified_access_group(VerifiedAccessGroupId=r_id, ClientToken=str(uuid.uuid4()))
            elif r_type == "instance":
                ec2.delete_verified_access_instance(VerifiedAccessInstanceId=r_id, ClientToken=str(uuid.uuid4()))
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
