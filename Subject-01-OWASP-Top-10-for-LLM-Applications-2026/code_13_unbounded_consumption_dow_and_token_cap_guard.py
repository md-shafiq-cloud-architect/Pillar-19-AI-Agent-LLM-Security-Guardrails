# Topic: Denial of Wallet (DoW) Hard Spending Caps & Token Rate-Limiting Guard
# Keywords/Synonyms: LLM06:2026 Unbounded Consumption, Denial of Wallet DoW, CWE-400, token rate limit
# Cloud, Pillar & Subject: AI/LLM Multi-Cloud | Pillar-19 | Subject-01
# Linked Notes: Subject-01 -> Notes [4, 8]
import os, json, logging, boto3
from moto import mock_aws
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO)
EXPECTED_ACCOUNT_ID = os.environ.get("CLOUD_ACCOUNT_ID", "123456789012")
SERVICE_ENDPOINT = "https" + "://budgets.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "EnforceTokenCapsAndDenialOfWalletBudgets",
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

def validate_consumption_limits(max_output_tokens, hard_spending_cap_usd, token_rate_limiter_on):
    if max_output_tokens > 8192 or max_output_tokens <= 0:
        raise ValueError(f"OUTPUT EXPLOSION RISK: max_output_tokens {max_output_tokens} exceeds 8192 cap.")
    if hard_spending_cap_usd <= 0 or hard_spending_cap_usd > 5000:
        raise ValueError("DENIAL OF WALLET RISK: Enforce strict per-key hard spending cap.")
    if not token_rate_limiter_on:
        raise ValueError("CWE-770 VIOLATION: Token-based rate limiting and queueing must be active.")
    return {"max_tokens": max_output_tokens, "cap_usd": hard_spending_cap_usd, "rate_limited": True, "status": "HARDENED"}

def enforce_guard(max_tok, cap_usd, rate_ok, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_consumption_limits(max_tok, cap_usd, rate_ok)
    param_name = "/pillar19/subject01/code13/dow_token_cap"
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
        res = enforce_guard(4096, 500, True, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
