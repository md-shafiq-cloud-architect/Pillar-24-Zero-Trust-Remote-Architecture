# Topic: Zero-Trust Control Plane vs Data Plane Network Isolation (NIST SP 800-207 Sec 3.4)
# Keywords/Synonyms: Control Plane Isolation, Data Plane Security Group, Anti-Lateral Movement
# Cloud, Pillar & Subject: AWS | Zero Trust & Remote Architecture | Subject-24
# Linked Notes: Subject-24 -> Notes [1, 3, 4]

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
            "Sid": "EnforceControlDataPlaneSecurityGroups",
            "Effect": "Allow",
            "Action": [
                "ec2:CreateVpc",
                "ec2:CreateSecurityGroup",
                "ec2:AuthorizeSecurityGroupIngress",
                "ec2:RevokeSecurityGroupEgress",
                "ec2:DeleteSecurityGroup",
                "ec2:DeleteVpc"
            ],
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on Network Isolation Guard")
    return True


def isolate_control_and_data_planes(ec2_client=None, ingress_cidr="10.24.1.0/24"):
    if ingress_cidr == "0.0.0.0/0" or ingress_cidr.endswith("/0"):
        raise ValueError("Zero-Trust Network Violation: Open 0.0.0.0/0 CIDR strictly prohibited")
    ec2 = ec2_client or boto3.client("ec2", region_name=REGION)
    try:
        vpc_id = ec2.create_vpc(CidrBlock="10.24.0.0/16")["Vpc"]["VpcId"]
        CREATED_RESOURCES.append(("vpc", vpc_id))
        cp_sg = ec2.create_security_group(
            GroupName="zta-control-plane-sg", Description="NIST 800-207 Control Plane", VpcId=vpc_id
        )["GroupId"]
        CREATED_RESOURCES.append(("sg", cp_sg))
        dp_sg = ec2.create_security_group(
            GroupName="zta-data-plane-sg", Description="NIST 800-207 Data Plane", VpcId=vpc_id
        )["GroupId"]
        CREATED_RESOURCES.append(("sg", dp_sg))
        ec2.authorize_security_group_ingress(
            GroupId=dp_sg,
            IpPermissions=[{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": ingress_cidr}]}]
        )
        return {"vpc_id": vpc_id, "control_plane_sg": cp_sg, "data_plane_sg": dp_sg}
    except ClientError as err:
        raise RuntimeError(f"Plane isolation failed: {err.response['Error']['Code']}") from err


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
