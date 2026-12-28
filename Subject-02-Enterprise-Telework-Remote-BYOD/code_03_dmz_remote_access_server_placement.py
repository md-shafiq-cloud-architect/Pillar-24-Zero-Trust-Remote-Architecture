# Topic: Dedicated DMZ Remote Access Server Placement & Perimeter Isolation (NIST SP 800-46r2 Sec 3.1 & 3.2)
# Keywords/Synonyms: DMZ Perimeter Placement, Jumping-Off Point Prevention, Dedicated Remote Gateway
# Cloud, Pillar & Subject: AWS | Enterprise Telework & Remote BYOD | Subject-02
# Linked Notes: Subject-02 -> Notes [1, 3]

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
            "Sid": "DedicatedDMZPerimeterGatewayLock",
            "Effect": "Allow",
            "Action": ["ec2:CreateVpc", "ec2:CreateSubnet", "ec2:CreateTags", "ec2:DeleteSubnet", "ec2:DeleteVpc"],
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on DMZ Placement Guard")
    return True

def provision_dmz_gateway_tier(ec2_client=None, placement_zone="DMZ", dedicated_host=True):
    if placement_zone != "DMZ" or not dedicated_host:
        raise ValueError("NIST SP 800-46r2 Sec 3.1/3.2 Violation: Remote servers must sit on dedicated DMZ hosts")
    ec2 = ec2_client or boto3.client("ec2", region_name=REGION)
    try:
        vpc_id = ec2.create_vpc(CidrBlock="10.46.0.0/16")["Vpc"]["VpcId"]
        CREATED_RESOURCES.append(("vpc", vpc_id))
        dmz_sub = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.46.1.0/24")["Subnet"]["SubnetId"]
        CREATED_RESOURCES.append(("subnet", dmz_sub))
        ec2.create_tags(Resources=[dmz_sub], Tags=[{"Key": "Tier", "Value": "Perimeter-DMZ-Dedicated"}])
        return {"vpc_id": vpc_id, "dmz_subnet_id": dmz_sub}
    except ClientError as err:
        raise RuntimeError(f"DMZ tier creation failed: {err.response['Error']['Code']}") from err

def cleanup_resources(ec2_client=None):
    ec2 = ec2_client or boto3.client("ec2", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "subnet":
                ec2.delete_subnet(SubnetId=r_id)
            elif r_type == "vpc":
                ec2.delete_vpc(VpcId=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
