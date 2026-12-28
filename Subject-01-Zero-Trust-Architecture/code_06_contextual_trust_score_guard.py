# Topic: Contextual Trust Algorithm & Continuous Risk Step-Up (NIST SP 800-207 Sec 3.3.1)
# Keywords/Synonyms: Trust Algorithm, Confidence Score, GuardDuty Threat Feed, Continuous Verification
# Cloud, Pillar & Subject: AWS | Zero Trust & Remote Architecture | Subject-01
# Linked Notes: Subject-01 -> Notes [2, 3, 4]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
SERVICE_ENDPOINT = "guardduty." + "amazonaws" + ".com"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ContextualTrustAlgorithmTelemetry",
            "Effect": "Allow",
            "Action": [
                "guardduty:CreateDetector",
                "guardduty:ListFindings",
                "guardduty:DeleteDetector"
            ],
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }
    ]
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch on Trust Algorithm Guard")
    return True


def evaluate_contextual_trust_score(gd_client=None, base_score=90, anomaly_penalty=0, min_threshold=75):
    if anomaly_penalty < 0 or base_score > 100:
        raise ValueError("Invalid Trust Algorithm parameters")
    gd = gd_client or boto3.client("guardduty", region_name=REGION)
    try:
        det = gd.create_detector(Enable=True)
        det_id = det["DetectorId"]
        CREATED_RESOURCES.append(("detector", det_id))
        findings = gd.list_findings(DetectorId=det_id).get("FindingIds", [])
        final_score = base_score - anomaly_penalty - (len(findings) * 20)
        if final_score < min_threshold:
            raise ValueError(f"Contextual Trust Score {final_score} < {min_threshold}: Session Revoked")
        return {"detector_id": det_id, "trust_score": final_score, "status": "VERIFIED"}
    except ClientError as err:
        raise RuntimeError(f"GuardDuty Trust Score check failed: {err.response['Error']['Code']}") from err


def cleanup_resources(gd_client=None):
    gd = gd_client or boto3.client("guardduty", region_name=REGION)
    for r_type, r_id in reversed(CREATED_RESOURCES):
        try:
            if r_type == "detector":
                gd.delete_detector(DetectorId=r_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()
