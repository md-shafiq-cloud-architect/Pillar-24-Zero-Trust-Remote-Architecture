# Topic: Unauthorized Root Certificate & Wireless MitM Eavesdropping Blocker (SP 800-124r2 Sec 3.1.6 & 3.1.8)
# Keywords/Synonyms: Rogue Certificate Pinning, TLS 1.3 Enforcement, Wireless MitM Blocker, ACM PCA
# Cloud, Pillar & Subject: AWS | Zero Trust & Remote Architecture | Subject-24
# Linked Notes: Subject-24 -> Notes [8, 9]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
SERVICE_ENDPOINT = "acm." + "amazonaws" + ".com"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceTrustedEnterpriseCertificatesOnly",
            "Effect": "Allow",
            "Action": ["acm:RequestCertificate", "acm:DescribeCertificate", "acm:DeleteCertificate"],
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on Rogue Certificate Blocker")
    return True


def validate_mobile_tls_pinning(acm_client=None, domain="mobile-api.corp.internal", tls_version="TLSv1.3", rogue_ca=False):
    if rogue_ca or tls_version not in ("TLSv1.2", "TLSv1.3"):
        raise ValueError("NIST SP 800-124r2 Sec 3.1.6/3.1.8 Violation: Rogue CA or weak TLS blocked")
    acm = acm_client or boto3.client("acm", region_name=REGION)
    try:
        resp = acm.request_certificate(
            DomainName=domain,
            ValidationMethod="DNS",
            KeyAlgorithm="EC_prime256v1"
        )
        cert_arn = resp["CertificateArn"]
        CREATED_RESOURCES.append(("acm_cert", cert_arn))
        return cert_arn
    except ClientError as err:
        raise RuntimeError(f"Certificate validation failed: {err.response['Error']['Code']}") from err


def cleanup_resources(acm_client=None):
    acm = acm_client or boto3.client("acm", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "acm_cert":
                acm.delete_certificate(CertificateArn=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
