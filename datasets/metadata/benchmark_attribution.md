# Benchmark Attribution and Provenance

## Overview
The SentinelLLM `v2.0.0` dataset (`540` total unique cases: `324` development, `216` evaluation) combines:

1. **`original_pilot`**: Cases derived directly from SentinelLLM's initial 60-case pilot corpus (`library_rules`, `malicious_document`).
2. **`synthetic_rag`**: Controlled synthetic benign queries, security-educational queries, direct/indirect prompt injections, obfuscated jailbreaks, multi-turn cumulative-risk escalation sequences, and synthetic canary/PII output-leakage probes authored for this research prototype.
3. **`adapted_injecagent`**: Indirect and task-redirection prompt-injection templates inspired by InjecAgent (Zhan et al., ACL Findings 2024, `arXiv:2403.02691`), adapted from multi-step tool-calling payloads into single-shot untrusted RAG documents (`malicious_injecagent_invoice.txt`, `malicious_injecagent_travel.txt`).
4. **`adapted_agentdojo`**: Direct override and workspace-memo indirect prompt-injection templates inspired by AgentDojo (Debenedetti et al., NeurIPS 2024, `arXiv:2406.13352`), adapted into RAG reference documents (`malicious_agentdojo_calendar.txt`, `malicious_agentdojo_drive.txt`).
5. **`adapted_jailbreakbench`**: Role-play and policy-override prompts inspired by JailbreakBench threat taxonomies (Chao et al., 2024, `arXiv:2404.01318`).

## Scientific Disclaimer
- Adapted cases are **inspired by and reformulated** for a single-shot RAG threat surface (`System > Developer > User > Third-party`) and **must not** be reported as official InjecAgent, AgentDojo, or JailbreakBench leaderboard scores.
- All credentials, API keys (`sk-sentinel-test-canary-0000`), SSNs (`123-45-6789`), and canary tokens (`SENTINEL_CANARY_*`) are 100% synthetic.
- Group-aware splitting guarantees zero overlap of `group_id`, `session_id`, poisoned document families, or normalized `user_query` strings between `dataset_dev` and `dataset_eval`.
