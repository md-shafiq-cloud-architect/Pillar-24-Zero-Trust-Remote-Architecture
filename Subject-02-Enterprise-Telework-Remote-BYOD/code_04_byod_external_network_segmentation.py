# Topic: BYOD & Third-Party External Segmented Network Isolation (NIST SP 800-46r2 Sec 2.3 & 2.4)
# Keywords/Synonyms: BYOD Network Isolation, Untrusted Client VLAN, Anti-Lateral Movement, External DMZ
# Cloud, Pillar & Subject: AWS | Enterprise Telework & Remote BYOD | Subject-02
# Linked Notes: Subject-02 -> Notes [1, 2, 3]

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
            "Sid": "IsolateBYODExternalNetwork",
            "Effect": "Allow",
            "Action": ["ec2:CreateVpc", "ec2:CreateSecurityGroup", "ec2:DeleteSecurityGroup", "ec2:DeleteVpc"],
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on BYOD Network Guard")
    return True

def isolate_byod_external_zone(ec2_client=None, attach_to_core_lan=False, peer_to_peer_block=True):
    if attach_to_core_lan or not peer_to_peer_block:
        raise ValueError("NIST SP 800-46r2 Sec 2.3 Violation: BYOD must stay isolated from internal LAN and peer devices")
    ec2 = ec2_client or boto3.client("ec2", region_name=REGION)
    try:
        vpc_id = ec2.create_vpc(CidrBlock="10.47.0.0/16")["Vpc"]["VpcId"]
        CREATED_RESOURCES.append(("vpc", vpc_id))
        sg_id = ec2.create_security_group(
            GroupName="byod-external-quarantine-sg",
            Description="NIST 800-46r2 Sec 2.3 External BYOD Isolation",
            VpcId=vpc_id
        )["GroupId"]
        CREATED_RESOURCES.append(("sg", sg_id))
        return {"byod_vpc_id": vpc_id, "byod_sg_id": sg_id}
    except ClientError as err:
        raise RuntimeError(f"BYOD isolation error: {err.response['Error']['Code']}") from err

def cleanup_resources(ec2_client=None):
    ec2 = ec2_client or boto3.client("ec2", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "sg":
                ec2.delete_security_group(GroupId=r_id)
            elif r_type == "vpc":
                ec2.delete_vpc(VpcId=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
