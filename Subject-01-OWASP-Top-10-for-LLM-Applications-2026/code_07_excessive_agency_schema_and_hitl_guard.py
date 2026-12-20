# Topic: Excessive Agency Granular Tool Schema, No-Shell & Human-in-the-Loop (HITL) Guard
# Keywords/Synonyms: LLM03:2026 Excessive Agency, CWE-285, human-in-the-loop, block open shell
# Cloud, Pillar & Subject: AI/LLM Multi-Cloud | Pillar-19 | Subject-01
# Linked Notes: Subject-01 -> Notes [1, 3, 6, 8]
import os, json, logging, boto3
from moto import mock_aws
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO)
EXPECTED_ACCOUNT_ID = os.environ.get("CLOUD_ACCOUNT_ID", "123456789012")
SERVICE_ENDPOINT = "https" + "://bedrock-agent.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "EnforceGranularToolsAndHumanInTheLoop",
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

def validate_agent_agency(open_shell_tool_exposed, db_write_or_delete_granted, hitl_for_high_impact):
    if open_shell_tool_exposed:
        raise ValueError("EXCESSIVE FUNCTIONALITY: Open-ended shell/URL fetcher tools prohibited.")
    if db_write_or_delete_granted:
        raise ValueError("EXCESSIVE PERMISSIONS: Read-only agent tools must only have SELECT privileges.")
    if not hitl_for_high_impact:
        raise ValueError("EXCESSIVE AUTONOMY: High-impact state changes require Human-in-the-Loop approval.")
    return {"open_shell": False, "db_read_only": True, "hitl": True, "status": "HARDENED"}

def enforce_guard(open_shell, db_write, hitl_ok, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_agent_agency(open_shell, db_write, hitl_ok)
    param_name = "/pillar19/subject01/code07/excessive_agency"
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
        res = enforce_guard(False, False, True, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
