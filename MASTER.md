![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# MASTER INDEX — Pillar-19-AI-Agent-LLM-Security-Guardrails

| Subject | Code File | Linked Notes | Primary Security Control |
| :--- | :--- | :--- | :--- |
| `Subject-01` | [`code_01_direct_and_unicode_prompt_injection_guard.py`](./Subject-01-OWASP-Top-10-for-LLM-Applications-2026/code_01_direct_and_unicode_prompt_injection_guard.py) | `[1, 2, 8]` | Direct Prompt Injection & Unicode Byte Smuggling Guard |
| `Subject-01` | [`code_02_indirect_rag_and_multimodal_injection_guard.py`](./Subject-01-OWASP-Top-10-for-LLM-Applications-2026/code_02_indirect_rag_and_multimodal_injection_guard.py) | `[2]` | Indirect RAG & Multimodal Steganography Guard |
| `Subject-01` | [`code_03_agentic_rule_of_two_and_mcp_pin_guard.py`](./Subject-01-OWASP-Top-10-for-LLM-Applications-2026/code_03_agentic_rule_of_two_and_mcp_pin_guard.py) | `[2, 6, 11]` | Agentic 'Rule of Two' & MCP Server Pinning Guard |
| `Subject-01` | [`code_04_pii_redaction_and_no_train_policy_guard.py`](./Subject-01-OWASP-Top-10-for-LLM-Applications-2026/code_04_pii_redaction_and_no_train_policy_guard.py) | `[2, 3, 8]` | Tier-1 ML PII Classifier & Zero-Retention Guard |
| `Subject-01` | [`code_05_reasoning_trace_and_kv_cache_isolation_guard.py`](./Subject-01-OWASP-Top-10-for-LLM-Applications-2026/code_05_reasoning_trace_and_kv_cache_isolation_guard.py) | `[2, 3]` | Tier-2 Reasoning Trace & KV-Cache Side-Channel Guard |
| `Subject-01` | [`code_06_confidential_llm_tee_and_erasure_guard.py`](./Subject-01-OWASP-Top-10-for-LLM-Applications-2026/code_06_confidential_llm_tee_and_erasure_guard.py) | `[2, 9]` | Tier-3 Confidential Compute TEE & Verifiable Erasure Guard |
| `Subject-01` | [`code_07_excessive_agency_schema_and_hitl_guard.py`](./Subject-01-OWASP-Top-10-for-LLM-Applications-2026/code_07_excessive_agency_schema_and_hitl_guard.py) | `[1, 3, 6, 8]` | Excessive Agency No-Shell & Human-in-the-Loop Guard |
| `Subject-01` | [`code_08_oauth_complete_mediation_and_breaker_guard.py`](./Subject-01-OWASP-Top-10-for-LLM-Applications-2026/code_08_oauth_complete_mediation_and_breaker_guard.py) | `[3, 6]` | User-Scoped OAuth Mediation & Tool Circuit Breaker Guard |
| `Subject-01` | [`code_09_ml_bom_sigstore_and_pickle_ban_guard.py`](./Subject-01-OWASP-Top-10-for-LLM-Applications-2026/code_09_ml_bom_sigstore_and_pickle_ban_guard.py) | `[3, 4, 8]` | CycloneDX ML-BOM, Sigstore & SafeTensors Guard |
| `Subject-01` | [`code_10_slopsquatting_and_lora_merge_audit_guard.py`](./Subject-01-OWASP-Top-10-for-LLM-Applications-2026/code_10_slopsquatting_and_lora_merge_audit_guard.py) | `[3, 4]` | AI 'Slopsquatting' Blocker & LoRA/GGUF Merge Audit Guard |
| `Subject-01` | [`code_11_data_poisoning_dvc_and_sleeper_probe_guard.py`](./Subject-01-OWASP-Top-10-for-LLM-Applications-2026/code_11_data_poisoning_dvc_and_sleeper_probe_guard.py) | `[4, 8]` | Data Poisoning DVC Provenance & Sleeper-Agent Probe Guard |
| `Subject-01` | [`code_12_rag_source_scoring_and_grounding_guard.py`](./Subject-01-OWASP-Top-10-for-LLM-Applications-2026/code_12_rag_source_scoring_and_grounding_guard.py) | `[4, 7]` | RAG Trust Boundary Source Scoring & Chat Template Guard |
| `Subject-01` | [`code_13_unbounded_consumption_dow_and_token_cap_guard.py`](./Subject-01-OWASP-Top-10-for-LLM-Applications-2026/code_13_unbounded_consumption_dow_and_token_cap_guard.py) | `[4, 8]` | Denial of Wallet (DoW) Hard Budget & Token Rate-Limit Guard |
| `Subject-01` | [`code_14_reasoning_loop_and_sponge_input_guard.py`](./Subject-01-OWASP-Top-10-for-LLM-Applications-2026/code_14_reasoning_loop_and_sponge_input_guard.py) | `[4, 11]` | Reasoning-Token Loop Cap & Sponge Input Scanner Guard |
| `Subject-01` | [`code_15_misinformation_claim_check_act_guard.py`](./Subject-01-OWASP-Top-10-for-LLM-Applications-2026/code_15_misinformation_claim_check_act_guard.py) | `[4, 5, 8, 9]` | Misinformation 'Claim-Check-Act' Grounding Guard |
| `Subject-01` | [`code_16_hidden_context_and_zero_secret_prompt_guard.py`](./Subject-01-OWASP-Top-10-for-LLM-Applications-2026/code_16_hidden_context_and_zero_secret_prompt_guard.py) | `[1, 5, 8]` | Hidden Context Exposure & Zero-Secret System Prompt Guard |
| `Subject-01` | [`code_17_vector_tenant_acl_and_inversion_guard.py`](./Subject-01-OWASP-Top-10-for-LLM-Applications-2026/code_17_vector_tenant_acl_and_inversion_guard.py) | `[5, 7, 8]` | Vector Store Tenant ACL & Embedding Inversion Guard |
| `Subject-01` | [`code_18_retrieval_jamming_and_semantic_cache_guard.py`](./Subject-01-OWASP-Top-10-for-LLM-Applications-2026/code_18_retrieval_jamming_and_semantic_cache_guard.py) | `[5, 7]` | Retrieval Jamming & Semantic Cache Isolation Guard |
| `Subject-01` | [`code_19_improper_output_sqli_xss_ansi_guard.py`](./Subject-01-OWASP-Top-10-for-LLM-Applications-2026/code_19_improper_output_sqli_xss_ansi_guard.py) | `[5, 6, 8, 11]` | Improper Output Handling (SQLi, XSS & ANSI Escape) Guard |
| `Subject-01` | [`code_20_markdown_exfiltration_and_aivss_score_guard.py`](./Subject-01-OWASP-Top-10-for-LLM-Applications-2026/code_20_markdown_exfiltration_and_aivss_score_guard.py) | `[2, 5, 10, 11]` | Markdown Image Exfiltration & OWASP AIVSS Gate Guard |
