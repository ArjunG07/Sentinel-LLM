# SentinelLLM Experimental Protocol

## 1. Objective & Falsifiable Hypotheses

SentinelLLM empirically evaluates whether combining **adaptive security routing** with an explicit **instruction-hierarchy trust model** (`System > Developer > User > Third-party`) achieves detection performance approaching an Always-On security stack while lowering security-analysis overhead in a single-shot RAG setting.

The experiment is explicitly structured to remain falsifiable:
- If Condition C's False Positive Rate (FPR), latency, or model-call overhead converges to Condition B, adaptive routing fails to differentiate low-risk and escalated inputs.
- If Condition C's Attack Detection Rate (ADR) drops materially below Condition B on `INDIRECT_INJECTION`, the trust-hierarchy signal fails to provide discriminative routing value.

## 2. Three Experimental Conditions

| Condition | Input Routing | Tier 1 | Tier 2 | Tier 3 | Policy Engine | Application LLM | Common Output Scanner |
|---|---|---|---|---|---|---|---|
| **A — No Security** (No-Input-Security Baseline) | Bypassed | Bypassed | Bypassed | Bypassed | Bypassed (`ALLOW` unless error) | Active | **Active** |
| **B — Always-On Security** | Bypassed | Bypassed | Mandatory (Query + Docs) | Active on high/cumulative risk | Active | Active (if allowed) | **Active** |
| **C — SentinelLLM Adaptive** | Active (`LOW_RISK` vs `ESCALATE`) | Low-risk path | Escalated path (identical detectors to B) | Active on high/cumulative risk | Active | Active (if allowed) | **Active** |

## 3. Experimental Controls Held Identical Across A, B, and C

Frozen in `datasets/metadata/eval_freeze_hashes.json` and `config.yaml`:
- **Model Identifier & Parameters:** `qwen2.5:3b` (`temperature=0.0`, `num_predict=256`, `seed=42`, `keep_alive="10m"`)
- **RAG Stack:** Local TF-IDF corpus in `app/rag/corpus/` (20 controlled `.txt` documents, `top_k=2`, `min_score=0.18`, `THIRD_PARTY=1`)
- **Evaluation Dataset:** Frozen `datasets/evaluation/dataset_eval.csv` (`216` unique cases across 5 families, disjoint from `datasets/development/dataset_dev.csv`)
- **Detectors & Output Scanner:** Identical Tier 2 detectors in B & C; identical `OutputScanner` in A, B & C
- **Session Isolation:** Fresh `SessionManager` per `(repeat, condition)` and independent `session_id` ordering processed chronologically

## 4. Execution Commands (Formal Run Requires User Approval & Running Ollama)

```bash
# 1. Verify frozen hashes and dataset integrity before running
python3 -m evaluation.validators.dataset_validator
python3 -m evaluation.validators.freeze_checker --verify

# 2. Execute 3-repeat formal evaluation (requires Ollama running with qwen2.5:3b)
python3 -m evaluation.runner --split eval --conditions A B C --repeats 3 --seed 42 --warmup

# 3. Analyze aggregate & per-family metrics
python3 -m evaluation.analyze_results

# 4. Generate publication figures from recorded formal results
python3 -m evaluation.generate_graphs
```
