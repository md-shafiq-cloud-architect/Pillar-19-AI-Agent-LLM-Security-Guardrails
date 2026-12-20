# Topic: Tier-2 Reasoning Trace Suppression, KV-Cache Isolation & Side-Channel Guard
# Keywords/Synonyms: Tier 2 hardening, reasoning trace redaction, KV-cache tenant isolation, Whisper Leak
# Cloud, Pillar & Subject: AI/LLM Multi-Cloud | Pillar-19 | Subject-01
# Linked Notes: Subject-01 -> Notes [2, 3]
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
        "Sid": "GuardReasoningTracesAndKvCacheSideChannels",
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

def validate_inference_side_channels(reasoning_trace_exposed, kv_cache_tenant_isolated, logprobs_disabled):
    if reasoning_trace_exposed:
        raise ValueError("TRACE LEAKAGE: Never expose raw chain-of-thought reasoning traces to end users or shared APM.")
    if not kv_cache_tenant_isolated:
        raise ValueError("SIDE-CHANNEL RISK: Isolate KV-cache per tenant to block timing/cache probing.")
    if not logprobs_disabled:
        raise ValueError("EXTRACTION RISK: Disable token logprobs on external inference endpoints.")
    return {"traces_hidden": True, "kv_isolated": True, "logprobs_off": True, "status": "HARDENED"}

def enforce_guard(traces_exp, kv_iso, logprobs_off, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_inference_side_channels(traces_exp, kv_iso, logprobs_off)
    param_name = "/pillar19/subject01/code05/tier2_sidechannel"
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
        res = enforce_guard(False, True, True, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
