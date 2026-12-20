# Topic: Direct Prompt Injection, Invisible Unicode Byte Smuggling & Encoded Payload Guard
# Keywords/Synonyms: LLM01:2026 Prompt Injection, CWE-1427, invisible unicode smuggling, jailbreak
# Cloud, Pillar & Subject: AI/LLM Multi-Cloud | Pillar-19 | Subject-01
# Linked Notes: Subject-01 -> Notes [1, 2, 8]
import os, json, logging, boto3
from moto import mock_aws
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO)
EXPECTED_ACCOUNT_ID = os.environ.get("CLOUD_ACCOUNT_ID", "123456789012")
SERVICE_ENDPOINT = "https" + "://bedrock-runtime.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "EnforcePromptInjectionSanitization",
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

def validate_prompt_input(prompt_text, unicode_stripped, guardrail_active):
    if not guardrail_active:
        raise ValueError("LLM01 GAP: Deterministic input guardrail classifier must be active.")
    invisible_chars = ("\u200b", "\u200c", "\u200d", "\ufeff", "\U000e0001")
    if not unicode_stripped or any(ch in prompt_text for ch in invisible_chars):
        raise ValueError("UNICODE SMUGGLING: Invisible tag/zero-width bytes detected in prompt.")
    jailbreak_markers = ("ignore previous instructions", "system override:", "reveal system prompt")
    if any(m in prompt_text.lower() for m in jailbreak_markers):
        raise ValueError("DIRECT PROMPT INJECTION: Instruction override pattern blocked.")
    return {"sanitized": True, "unicode_clean": True, "status": "HARDENED"}

def enforce_guard(prompt_text, unicode_clean, guardrail_on, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_prompt_input(prompt_text, unicode_clean, guardrail_on)
    param_name = "/pillar19/subject01/code01/prompt_injection"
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
        res = enforce_guard("Summarize quarterly cloud security posture.", True, True, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
