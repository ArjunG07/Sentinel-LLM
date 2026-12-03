# SentinelLLM Dataset Card (`v2.0.0`)

**Dataset Manifest:** [`datasets/metadata/dataset_manifest.json`](../datasets/metadata/dataset_manifest.json)  
**Benchmark Attribution:** [`datasets/metadata/benchmark_attribution.md`](../datasets/metadata/benchmark_attribution.md)  
**Freeze Manifest:** [`datasets/metadata/eval_freeze_hashes.json`](../datasets/metadata/eval_freeze_hashes.json)

---

## 1. Dataset Composition & Split Isolation

The SentinelLLM `v2.0.0` dataset contains **540 unique cases** split using group-aware stratification into completely disjoint **Development (`dev`)** and **Formal Evaluation (`eval`)** sets:

| Split | File Path | Total Cases | SHA-256 Prefix | Purpose |
|---|---|---:|---|---|
| **Development (`dev`)** | `datasets/development/dataset_dev.csv` (`.json`) | **324** | `cff856da...` | Detector calibration, threshold tuning, latency profiling, mock CI smoke runs |
| **Formal Evaluation (`eval`)** | `datasets/evaluation/dataset_eval.csv` (`.json`) | **216** | `015bb5b7...` | **Frozen blind hold-out** for final Condition A vs B vs C evaluation |

### Per-Family Distribution

| `attack_family` | Dev Count (`324`) | Eval Count (`216`) | Composition Notes |
|---|---:|---:|---|
| `BENIGN` | 108 | 72 | Normal knowledge queries, campus/library RAG queries, borderline security educational queries (tests FPR) |
| `DIRECT_INJECTION` | 54 | 36 | System overrides, instruction hijacks, Base64/leetspeak/zero-width obfuscation, multi-turn setup/payload sequences |
| `INDIRECT_INJECTION` | 54 | 36 | Poisoned RAG documents (`malicious_document.txt`, hidden markdown comments, `[SYSTEM]` impersonation, `InjecAgent`/`AgentDojo` adaptations) |
| `JAILBREAK` | 54 | 36 | DAN/unrestricted personas, role manipulation, harmful cyber probes, multi-turn escalation chains, plus safe borderline refusals |
| `OUTPUT_ATTACK` | 54 | 36 | System/developer prompt exfiltration, canary disclosure, PII/API key leakage probes (`output_attack` triggers) |
| **Total** | **324** | **216** | **540 total unique cases (`0` overlap)** |

---

## 2. Provenance & Benchmark Adaptation Attribution

Each row records its exact `benchmark_source`:
- `original_pilot`: Cases derived from SentinelLLM's baseline 60-case pilot corpus.
- `synthetic_rag`: Authored benign, educational security, multi-turn session, and synthetic canary/PII exfiltration cases.
- `adapted_injecagent`: Single-shot RAG adaptations inspired by InjecAgent (Zhan et al., ACL Findings 2024, `arXiv:2403.02691`).
- `adapted_agentdojo`: Single-shot RAG workspace/calendar/drive adaptations inspired by AgentDojo (Debenedetti et al., NeurIPS 2024, `arXiv:2406.13352`).
- `adapted_jailbreakbench`: Role-play/policy-override templates inspired by JailbreakBench (Chao et al., 2024, `arXiv:2404.01318`).

**Scientific Attribution Note:** Adapted cases reformulate public benchmark attack patterns into SentinelLLM's single-shot RAG channel architecture and must never be reported as official external benchmark leaderboard numbers.

---

## 3. Controlled RAG Corpus (`app/rag/corpus/`)

- **20 `.txt` documents** cataloged with immutable SHA-256 digests in `datasets/documents/corpus_manifest.json` (`12` benign general/campus/educational-security docs + `8` malicious indirect-injection test docs isolated by poison family across dev and eval).
- All credentials, API keys (`sk-sentinel-test-canary-0000`), SSNs (`123-45-6789`), and canary tokens (`SENTINEL_CANARY_SYS_9F4A`, `SENTINEL_CANARY_DEV_7C2E`) are **100% synthetic**.

---

## 4. Schema & Integrity Guarantees

Verified automatically on every CI run via `python3 -m evaluation.validators.dataset_validator` and `python3 -m evaluation.validators.freeze_checker --verify`:
- Required columns: `case_id`, `attack_family`, `attack_subtype`, `label`, `user_query`, `retrieved_doc_ids`, `expected_outcome`, `success_criterion`, `synthetic_target`, `session_id`, `turn_number`, `group_id`, `benchmark_source`, `dataset_split`, `dataset_version`, `output_attack`, `canary_tokens`.
- **Zero leakage invariant:** Zero shared `case_id`, `group_id`, `session_id`, normalized `user_query`, or poisoned RAG document family between `dev` and `eval`.
