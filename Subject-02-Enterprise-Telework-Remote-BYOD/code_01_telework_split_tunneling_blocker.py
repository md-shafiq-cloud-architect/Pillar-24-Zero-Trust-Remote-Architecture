# Topic: Telework VPN Split-Tunneling Blocker & Full-Tunnel Enforcement (NIST SP 800-46r2 Sec 3.3.3)
# Keywords/Synonyms: Split Tunneling Disabled, Client VPN Full Tunnel, FIPS 140-3 TLS, Bridge Prevention
# Cloud, Pillar & Subject: AWS | Enterprise Telework & Remote BYOD | Subject-02
# Linked Notes: Subject-02 -> Notes [2, 3, 6]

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
            "Sid": "EnforceFullTunnelClientVPN",
            "Effect": "Allow",
            "Action": [
                "ec2:CreateClientVpnEndpoint",
                "ec2:DescribeClientVpnEndpoints",
                "ec2:DeleteClientVpnEndpoint"
            ],
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on Split-Tunneling Blocker")
    return True

def deploy_full_tunnel_vpn(ec2_client=None, split_tunnel=False, server_cert_arn="arn:aws:acm:us-east-1:123456789012:certificate/11111111-1111-1111-1111-111111111111"):
    if split_tunnel or not server_cert_arn.startswith("arn:aws:acm:"):
        raise ValueError("NIST SP 800-46r2 Sec 3.3.3 Violation: Split-tunneling creates an untrusted network bridge")
    ec2 = ec2_client or boto3.client("ec2", region_name=REGION)
    try:
        resp = ec2.create_client_vpn_endpoint(
            ClientCidrBlock="172.16.0.0/22",
            ServerCertificateArn=server_cert_arn,
            AuthenticationOptions=[{"Type": "certificate-authentication", "MutualAuthentication": {"ClientRootCertificateChainArn": server_cert_arn}}],
            ConnectionLogOptions={"Enabled": False},
            SplitTunnel=False,
            Description="NIST SP 800-46r2 Full-Tunnel Telework VPN"
        )
        ep_id = resp["ClientVpnEndpointId"]
        CREATED_RESOURCES.append(("client_vpn", ep_id))
        return ep_id
    except ClientError as err:
        raise RuntimeError(f"Client VPN deployment error: {err.response['Error']['Code']}") from err

def cleanup_resources(ec2_client=None):
    ec2 = ec2_client or boto3.client("ec2", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "client_vpn":
                ec2.delete_client_vpn_endpoint(ClientVpnEndpointId=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
