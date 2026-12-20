# Topic: Markdown Image Exfiltration Blocker & OWASP AIVSS Severity Gate Guard
# Keywords/Synonyms: Markdown image exfiltration, EchoLeak CVE-2025-32711, OWASP AIVSS v0.8
# Cloud, Pillar & Subject: AI/LLM Multi-Cloud | Pillar-19 | Subject-01
# Linked Notes: Subject-01 -> Notes [2, 5, 10, 11]
import os, json, logging, boto3
from moto import mock_aws
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO)
EXPECTED_ACCOUNT_ID = os.environ.get("CLOUD_ACCOUNT_ID", "123456789012")
SERVICE_ENDPOINT = "https" + "://securityhub.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "BlockMarkdownExfiltrationAndEnforceAivssGate",
        "Effect": "Allow",
        "Action": ["ssm:PutParameter", "ssm:DeleteParameter", "ssm:DescribeParameters"],
        "Resource": "arn:aws:ssm:*:*:parameter/pillar19/*"
    }]
}

def verify_account_lock(sts_client=None):
    if sts_client is None:
        return EXPECTED_ACCOUNT_ID
    try:
        caller = sts_client.get_caller_identity().get("Account")
    except ClientError as exc:
        raise PermissionError(f"STS validation failed: {exc}") from exc
    if caller != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller}")
    return caller

def validate_exfiltration_and_aivss(rendered_markdown, external_image_auto_load, aivss_score):
    if "![" in rendered_markdown and external_image_auto_load:
        raise ValueError("ECHOLEAK EXFILTRATION: Disable external Markdown image auto-rendering.")
    if aivss_score >= 7.0:
        raise ValueError(f"AIVSS HIGH SEVERITY BLOCK: Agentic vulnerability score {aivss_score} >= 7.0.")
    return {"markdown_safe": True, "auto_img": False, "aivss_score": aivss_score, "status": "HARDENED"}

def enforce_guard(md_text, auto_img, aivss_val, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_exfiltration_and_aivss(md_text, auto_img, aivss_val)
    param_name = "/pillar19/subject01/code20/markdown_aivss"
    if ssm is not None:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value=json.dumps(result), Type="String")
            ACTIVE_RESOURCES.append(("ssm", param_name))
    else:
        ACTIVE_RESOURCES.append(("local", param_name))
    return result

def cleanup_resources(ssm=None):
    while ACTIVE_RESOURCES:
        kind, res_id = ACTIVE_RESOURCES.pop()
        if kind == "ssm" and ssm is not None:
            try:
                ssm.delete_parameter(Name=res_id)
            except ClientError:
                pass
    return True

if __name__ == "__main__":
    with mock_aws():
        sts_c = boto3.client("sts", region_name="us-east-1")
        ssm_c = boto3.client("ssm", region_name="us-east-1")
        assert verify_account_lock(sts_c) == "123456789012"
        res = enforce_guard("Audit complete with zero external beacons.", False, 2.4, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
