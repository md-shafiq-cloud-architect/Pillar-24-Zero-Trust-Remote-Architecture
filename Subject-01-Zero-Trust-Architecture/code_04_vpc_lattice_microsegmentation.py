# Topic: Service-to-Service Micro-Segmentation & Enclave PEP (NIST SP 800-207 Sec 3.1.2 & 3.2.2)
# Keywords/Synonyms: VPC Lattice, Micro-Segmentation, Service Mesh Auth Policy, Enclave ZTA
# Cloud, Pillar & Subject: AWS | Zero Trust & Remote Architecture | Subject-01
# Linked Notes: Subject-01 -> Notes [2, 3, 13]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
SERVICE_ENDPOINT = "vpc-lattice." + "amazonaws" + ".com"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "VPCLatticeMicroSegmentationLock",
            "Effect": "Allow",
            "Action": [
                "vpc-lattice:CreateServiceNetwork",
                "vpc-lattice:PutAuthPolicy",
                "vpc-lattice:DeleteServiceNetwork"
            ],
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized account blocked at VPC Lattice enclave")
    return True


def build_microsegmented_enclave(lattice_client=None, allow_unauthenticated=False):
    if allow_unauthenticated:
        raise ValueError("Zero-Trust Violation: Anonymous unauthenticated traffic forbidden in Enclave")
    lattice = lattice_client or boto3.client("vpc-lattice", region_name=REGION)
    auth_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{EXPECTED_ACCOUNT_ID}:root"},
                "Action": "vpc-lattice-svcs:Invoke",
                "Resource": "*",
                "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-zta123456"}}
            }
        ]
    }
    try:
        net = lattice.create_service_network(
            name="zta-enclave-net-01", authType="AWS_IAM", clientToken=str(uuid.uuid4())
        )
        net_id = net["id"]
        CREATED_RESOURCES.append(("service_network", net_id))
        lattice.put_auth_policy(resourceIdentifier=net_id, policy=json.dumps(auth_doc))
        return net_id
    except ClientError as err:
        raise RuntimeError(f"VPC Lattice enclave setup failed: {err.response['Error']['Code']}") from err


def cleanup_resources(lattice_client=None):
    lattice = lattice_client or boto3.client("vpc-lattice", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "service_network":
                lattice.delete_service_network(serviceNetworkIdentifier=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
