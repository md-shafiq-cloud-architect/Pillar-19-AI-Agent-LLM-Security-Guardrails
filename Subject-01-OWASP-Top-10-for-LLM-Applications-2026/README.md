![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-01: OWASP Top 10 for LLM Applications 2026

**Owner:** MD SHAFIQUL ISLAM SHRABAN (`md-shafiq-cloud-architect`)  
**Repository:** `Pillar-19-AI-Agent-LLM-Security-Guardrails`  
**Verified Source Notes:** `Subject-01 -> Notes [1..11]`

---

## [`code_01_direct_and_unicode_prompt_injection_guard.py`](./code_01_direct_and_unicode_prompt_injection_guard.py) — Direct Prompt Injection & Unicode Byte Smuggling Guard
**Linked Source Notes:** `Subject-01 -> Notes [1, 2, 8]`

### Architect X-Ray
Sanitizes user prompts against direct jailbreak overrides and strips invisible zero-width/Unicode tag bytes (CWE-1427).

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** export CLOUD_ACCOUNT_ID='123456789012'; pass prompt_text, unicode_clean=True, guardrail_on=True.
* **2. Tightening vs. Relaxation:** Tighten with dual-layer semantic prompt classifiers and strict Unicode NFKC normalization.
* **3. Live Execution & Verification:** `python3 code_01_direct_and_unicode_prompt_injection_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and block offending user sessions at the API gateway.

---

## [`code_02_indirect_rag_and_multimodal_injection_guard.py`](./code_02_indirect_rag_and_multimodal_injection_guard.py) — Indirect RAG & Multimodal Steganography Guard
**Linked Source Notes:** `Subject-01 -> Notes [2]`

### Architect X-Ray
Isolates untrusted retrieved documents in strict data delimiters and scans image/audio inputs via OCR/ASR classifiers for steganographic injections.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass delimited=True, media_scanned=True, and stego_found=False into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten by stripping metadata/EXIF and downsampling images before vision model ingestion.
* **3. Live Execution & Verification:** `python3 code_02_indirect_rag_and_multimodal_injection_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and quarantine poisoned external documents immediately.

---

## [`code_03_agentic_rule_of_two_and_mcp_pin_guard.py`](./code_03_agentic_rule_of_two_and_mcp_pin_guard.py) — Agentic 'Rule of Two' & MCP Server Pinning Guard
**Linked Source Notes:** `Subject-01 -> Notes [2, 6, 11]`

### Architect X-Ray
Enforces Meta's Rule of Two so an agent never combines untrusted input, sensitive data, and external state changes simultaneously, and pins signed MCP servers.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass untrusted=True, sensitive=True, state_chg=False, and mcp_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with cryptographic SHA-256 pinning of MCP tool manifests and read-only session scopes.
* **3. Live Execution & Verification:** `python3 code_03_agentic_rule_of_two_and_mcp_pin_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and revoke unpinned MCP tool registrations immediately.

---

## [`code_04_pii_redaction_and_no_train_policy_guard.py`](./code_04_pii_redaction_and_no_train_policy_guard.py) — Tier-1 ML PII Classifier & Zero-Retention Guard
**Linked Source Notes:** `Subject-01 -> Notes [2, 3, 8]`

### Architect X-Ray
Runs ML-based NER PII/PHI scrubbing, enforces user ACL filtering prior to vector retrieval, and verifies zero-data-retention provider DPAs.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass pii_ok=True, acl_ok=True, and zdr_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with both pre-inference input scrubbing and post-inference DLP output scanning.
* **3. Live Execution & Verification:** `python3 code_04_pii_redaction_and_no_train_policy_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and purge any leaked PII records from application logs.

---

## [`code_05_reasoning_trace_and_kv_cache_isolation_guard.py`](./code_05_reasoning_trace_and_kv_cache_isolation_guard.py) — Tier-2 Reasoning Trace & KV-Cache Side-Channel Guard
**Linked Source Notes:** `Subject-01 -> Notes [2, 3]`

### Architect X-Ray
Suppresses raw chain-of-thought reasoning traces from end users/APM, isolates tenant KV-caches, and disables token logprobs.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass traces_exp=False, kv_iso=True, and logprobs_off=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with random response padding to mitigate encrypted traffic length inference (Whisper Leak).
* **3. Live Execution & Verification:** `python3 code_05_reasoning_trace_and_kv_cache_isolation_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and flush shared inference KV-caches on tenant switch.

---

## [`code_06_confidential_llm_tee_and_erasure_guard.py`](./code_06_confidential_llm_tee_and_erasure_guard.py) — Tier-3 Confidential Compute TEE & Verifiable Erasure Guard
**Linked Source Notes:** `Subject-01 -> Notes [2, 9]`

### Architect X-Ray
Protects sensitive inference in hardware TEEs (AWS Nitro Enclaves/Intel TDX/AMD SEV-SNP) with DP-SGD and verifiable data erasure workflows.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass tee_name='aws-nitro-enclaves', erasure_ok=True, and dp_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with cryptographic enclave attestation before releasing model decryption keys.
* **3. Live Execution & Verification:** `python3 code_06_confidential_llm_tee_and_erasure_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and execute verifiable unlearning/erasure on GDPR/HIPAA requests.

---

## [`code_07_excessive_agency_schema_and_hitl_guard.py`](./code_07_excessive_agency_schema_and_hitl_guard.py) — Excessive Agency No-Shell & Human-in-the-Loop Guard
**Linked Source Notes:** `Subject-01 -> Notes [1, 3, 6, 8]`

### Architect X-Ray
Blocks open-ended shell/URL tools, enforces read-only SELECT database permissions, and mandates Human-in-the-Loop (HITL) approval for high-impact actions.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass open_shell=False, db_write=False, and hitl_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten tool JSON schemas with strict enum allowlists and zero wildcard arguments.
* **3. Live Execution & Verification:** `python3 code_07_excessive_agency_schema_and_hitl_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and suspend autonomous tool execution on policy violation.

---

## [`code_08_oauth_complete_mediation_and_breaker_guard.py`](./code_08_oauth_complete_mediation_and_breaker_guard.py) — User-Scoped OAuth Mediation & Tool Circuit Breaker Guard
**Linked Source Notes:** `Subject-01 -> Notes [3, 6]`

### Architect X-Ray
Executes tools under user-scoped OAuth tokens instead of global admin credentials, enforces authorization in code, and activates tool rate-limit circuit breakers.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass oauth_ok=True, med_ok=True, and breaker_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten OAuth scopes to single-action short-lived tokens with per-minute step limits.
* **3. Live Execution & Verification:** `python3 code_08_oauth_complete_mediation_and_breaker_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and trip circuit breakers when anomalous tool bursts occur.

---

## [`code_09_ml_bom_sigstore_and_pickle_ban_guard.py`](./code_09_ml_bom_sigstore_and_pickle_ban_guard.py) — CycloneDX ML-BOM, Sigstore & SafeTensors Guard
**Linked Source Notes:** `Subject-01 -> Notes [3, 4, 8]`

### Architect X-Ray
Bans unsafe Python pickle serialization (.pkl/.pt) in favor of safetensors and enforces Sigstore model signatures with CycloneDX ML-BOM / OWASP AIBOM.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass fmt='safetensors', signed_ok=True, and bom_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten CI/CD model registries to reject any artifact lacking OpenSSF Model Signing verification.
* **3. Live Execution & Verification:** `python3 code_09_ml_bom_sigstore_and_pickle_ban_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and quarantine unsigned or pickle-based model checkpoints.

---

## [`code_10_slopsquatting_and_lora_merge_audit_guard.py`](./code_10_slopsquatting_and_lora_merge_audit_guard.py) — AI 'Slopsquatting' Blocker & LoRA/GGUF Merge Audit Guard
**Linked Source Notes:** `Subject-01 -> Notes [3, 4]`

### Architect X-Ray
Blocks hallucinated package names against vetted internal registries, verifies LoRA adapter signatures, and mandates post-quantization red-team checks.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass pkg_ok=True, lora_ok=True, and redteam_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten dependency installers to resolve strictly from private CodeArtifact/Artifactory mirrors.
* **3. Live Execution & Verification:** `python3 code_10_slopsquatting_and_lora_merge_audit_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and roll back any unverified LoRA adapter or merged model.

---
## [`code_11_data_poisoning_dvc_and_sleeper_probe_guard.py`](./code_11_data_poisoning_dvc_and_sleeper_probe_guard.py) — Data Poisoning DVC Provenance & Sleeper-Agent Probe Guard
**Linked Source Notes:** `Subject-01 -> Notes [4, 8]`

### Architect X-Ray
Verifies training dataset hashes via DVC, filters statistical/embedding outliers, and runs post-alignment trigger probing against sleeper backdoors.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass dvc_ok=True, outlier_ok=True, and probe_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with cryptographic dataset signing and multi-seed adversarial trigger probing.
* **3. Live Execution & Verification:** `python3 code_11_data_poisoning_dvc_and_sleeper_probe_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and roll back poisoned training runs to last verified DVC commit.

---

## [`code_12_rag_source_scoring_and_grounding_guard.py`](./code_12_rag_source_scoring_and_grounding_guard.py) — RAG Trust Boundary Source Scoring & Chat Template Guard
**Linked Source Notes:** `Subject-01 -> Notes [4, 7]`

### Architect X-Ray
Enforces >= 0.85 source reputation scoring for RAG ingestion, requires human review on retraining loops, and signs chat templates like code.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass score=0.95, hitl_retrain=True, and tmpl_signed=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten RAG ingestion to allowlist-only authoritative domains and static Jinja template linting.
* **3. Live Execution & Verification:** `python3 code_12_rag_source_scoring_and_grounding_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and purge low-trust documents from the vector corpus.

---

## [`code_13_unbounded_consumption_dow_and_token_cap_guard.py`](./code_13_unbounded_consumption_dow_and_token_cap_guard.py) — Denial of Wallet (DoW) Hard Budget & Token Rate-Limit Guard
**Linked Source Notes:** `Subject-01 -> Notes [4, 8]`

### Architect X-Ray
Caps max_output_tokens <= 8192, enforces per-key hard spending budgets, and enables token-based rate limiting (CWE-400 / CWE-770).

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass max_tok=4096, cap_usd=500, and rate_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten per-user token-per-minute quotas and automatic API key suspension at 90% budget.
* **3. Live Execution & Verification:** `python3 code_13_unbounded_consumption_dow_and_token_cap_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and throttle abusive API keys immediately on cost spikes.

---

## [`code_14_reasoning_loop_and_sponge_input_guard.py`](./code_14_reasoning_loop_and_sponge_input_guard.py) — Reasoning-Token Loop Cap & Sponge Input Scanner Guard
**Linked Source Notes:** `Subject-01 -> Notes [4, 11]`

### Architect X-Ray
Caps autonomous agent steps <= 10 to prevent thinking-token loops, scans inputs for adversarial sponge payloads, and keeps inference engines patched.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass steps=5, sponge_ok=True, and patched_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten reasoning token budgets per request and isolate GPU workers with strict timeouts.
* **3. Live Execution & Verification:** `python3 code_14_reasoning_loop_and_sponge_input_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and terminate runaway reasoning/agent loops immediately.

---

## [`code_15_misinformation_claim_check_act_guard.py`](./code_15_misinformation_claim_check_act_guard.py) — Misinformation 'Claim-Check-Act' Grounding Guard
**Linked Source Notes:** `Subject-01 -> Notes [4, 5, 8, 9]`

### Architect X-Ray
Prevents confabulation-driven actions (CWE-1426) by enforcing deterministic Claim-Check-Act verification against authoritative data sources.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass source_ok=True, cca_ok=True, and label_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten high-stakes workflows to require cryptographic citation verification before execution.
* **3. Live Execution & Verification:** `python3 code_15_misinformation_claim_check_act_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and block downstream actions lacking authoritative ground truth.

---

## [`code_16_hidden_context_and_zero_secret_prompt_guard.py`](./code_16_hidden_context_and_zero_secret_prompt_guard.py) — Hidden Context Exposure & Zero-Secret System Prompt Guard
**Linked Source Notes:** `Subject-01 -> Notes [1, 5, 8]`

### Architect X-Ray
Blocks embedding API keys or passwords in system prompts (CWE-798) and externalizes authorization logic into deterministic application code.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass sys_prompt='You are a helpful enterprise assistant.', ext_authz=True, and ext_guard=True.
* **2. Tightening vs. Relaxation:** Tighten with automated secret scanning on all prompt templates before deployment.
* **3. Live Execution & Verification:** `python3 code_16_hidden_context_and_zero_secret_prompt_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and rotate any credential ever placed inside a system prompt.

---

## [`code_17_vector_tenant_acl_and_inversion_guard.py`](./code_17_vector_tenant_acl_and_inversion_guard.py) — Vector Store Tenant ACL & Embedding Inversion Guard
**Linked Source Notes:** `Subject-01 -> Notes [5, 7, 8]`

### Architect X-Ray
Enforces server-side tenant filtering inside vector queries, hides raw similarity scores/embeddings against Vec2Text inversion, and encrypts indices with KMS.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass tenant_ok=True, scores_hidden=True, and kms_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten high-sensitivity tenants with physically separate vector indices/namespaces.
* **3. Live Execution & Verification:** `python3 code_17_vector_tenant_acl_and_inversion_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and disable raw vector export APIs immediately.

---

## [`code_18_retrieval_jamming_and_semantic_cache_guard.py`](./code_18_retrieval_jamming_and_semantic_cache_guard.py) — Retrieval Jamming & Semantic Cache Isolation Guard
**Linked Source Notes:** `Subject-01 -> Notes [5, 7]`

### Architect X-Ray
Scopes semantic caches by tenant permissions, cascade-deletes embeddings when source docs are purged, and detects retrieval jamming blocker docs.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass cache_ok=True, del_ok=True, and jam_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten semantic cache similarity thresholds (>= 0.96) and enforce TTL expiration.
* **3. Live Execution & Verification:** `python3 code_18_retrieval_jamming_and_semantic_cache_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and flush semantic caches upon source document revocation.

---

## [`code_19_improper_output_sqli_xss_ansi_guard.py`](./code_19_improper_output_sqli_xss_ansi_guard.py) — Improper Output Handling (SQLi, XSS & ANSI Escape) Guard
**Linked Source Notes:** `Subject-01 -> Notes [5, 6, 8, 11]`

### Architect X-Ray
Blocks raw <script> tags and ANSI terminal escape sequences (CWE-116/CWE-79) and mandates parameterized SQL queries and strict CSP headers.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass out_text='Safe sanitized summary report.', param_sql=True, and csp_ok=True.
* **2. Tightening vs. Relaxation:** Tighten with context-aware output encoders and AST validation for any generated SQL/code.
* **3. Live Execution & Verification:** `python3 code_19_improper_output_sqli_xss_ansi_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and reject unescaped LLM output before downstream rendering.

---

## [`code_20_markdown_exfiltration_and_aivss_score_guard.py`](./code_20_markdown_exfiltration_and_aivss_score_guard.py) — Markdown Image Exfiltration & OWASP AIVSS Gate Guard
**Linked Source Notes:** `Subject-01 -> Notes [2, 5, 10, 11]`

### Architect X-Ray
Blocks zero-click Markdown image data exfiltration (EchoLeak CVE-2025-32711) and gates deployments with OWASP AIVSS severity scores >= 7.0.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass md_text='Audit complete with zero external beacons.', auto_img=False, and aivss_val=2.4.
* **2. Tightening vs. Relaxation:** Tighten Markdown renderers with domain-allowlisted image proxies and strict CSP img-src.
* **3. Live Execution & Verification:** `python3 code_20_markdown_exfiltration_and_aivss_score_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and strip all external image/link beacons from chat outputs.

---
