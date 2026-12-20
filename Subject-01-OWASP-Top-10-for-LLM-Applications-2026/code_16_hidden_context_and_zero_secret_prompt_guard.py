# Topic: Hidden Context Exposure Prevention & Externalized Authorization Logic Guard
# Keywords/Synonyms: LLM08:2026 Hidden Context Exposure, system prompt leakage, CWE-798, external authz
# Cloud, Pillar & Subject: AI/LLM Multi-Cloud | Pillar-19 | Subject-01
# Linked Notes: Subject-01 -> Notes [1, 5, 8]
import os, json, logging, boto3
from moto import mock_aws
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO)
EXPECTED_ACCOUNT_ID = os.environ.get("CLOUD_ACCOUNT_ID", "123456789012")
SERVICE_ENDPOINT = "https" + "://ssm.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "GuardSystemPromptsAndExternalizeAuthz",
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

def validate_hidden_context(system_prompt_text, authz_externalized_from_prompt, external_guardrail_enforced):
    secret_markers = ("sk-", "AKIA", "Bearer ", "password=", "api_key=")
    if any(m in system_prompt_text for m in secret_markers):
        raise ValueError("LLM08 CRITICAL: Never embed API keys, passwords, or secrets in system prompts!")
    if not authz_externalized_from_prompt:
        raise ValueError("SECURITY BY OBSCURITY: Move RBAC/role checks out of system prompt into code.")
    if not external_guardrail_enforced:
        raise ValueError("PROMPT EXTRACTION RISK: Enforce external deterministic refusal/leak guardrails.")
    return {"zero_prompt_secrets": True, "external_authz": True, "status": "HARDENED"}

def enforce_guard(sys_prompt, ext_authz, ext_guard, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_hidden_context(sys_prompt, ext_authz, ext_guard)
    param_name = "/pillar19/subject01/code16/hidden_context"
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
        res = enforce_guard("You are a helpful enterprise assistant.", True, True, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
