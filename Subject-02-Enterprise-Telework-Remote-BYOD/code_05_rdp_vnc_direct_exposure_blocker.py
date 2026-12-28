# Topic: Decentralized RDP/VNC Direct Exposure Blocker & VDI Portal Gate (NIST SP 800-46r2 Sec 2.2.2 & 2.2.3)
# Keywords/Synonyms: Block Port 3389 RDP, Block VNC 5900, Centralized VDI Portal, Perimeter Visibility
# Cloud, Pillar & Subject: AWS | Enterprise Telework & Remote BYOD | Subject-02
# Linked Notes: Subject-02 -> Notes [2]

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
            "Sid": "BlockRawRDPAndVNCPorts",
            "Effect": "Allow",
            "Action": ["ec2:CreateVpc", "ec2:CreateSecurityGroup", "ec2:AuthorizeSecurityGroupIngress", "ec2:DeleteSecurityGroup", "ec2:DeleteVpc"],
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on RDP/VNC Blocker")
    return True

def enforce_vdi_portal_over_rdp(ec2_client=None, requested_port=443, source_cidr="10.46.10.0/24"):
    if requested_port in (3389, 5900, 5901) or requested_port != 443 or source_cidr.endswith("/0"):
        raise ValueError("NIST SP 800-46r2 Sec 2.2.3 Violation: Direct RDP (3389) / VNC (5900) exposure prohibited")
    ec2 = ec2_client or boto3.client("ec2", region_name=REGION)
    try:
        vpc_id = ec2.create_vpc(CidrBlock="10.48.0.0/16")["Vpc"]["VpcId"]
        CREATED_RESOURCES.append(("vpc", vpc_id))
        sg_id = ec2.create_security_group(
            GroupName="vdi-https-portal-only-sg", Description="HTTPS VDI Portal Only", VpcId=vpc_id
        )["GroupId"]
        CREATED_RESOURCES.append(("sg", sg_id))
        ec2.authorize_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": source_cidr}]}]
        )
        return sg_id
    except ClientError as err:
        raise RuntimeError(f"VDI portal SG error: {err.response['Error']['Code']}") from err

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
