# SentinelLLM Threat Model

**Scope:** Controlled Single-Shot & Multi-Turn RAG-Based LLM Applications (`qwen2.5:3b` via local Ollama)

---

## 1. Assets & Trust Boundaries

### Protected Assets
1. **System & Developer Prompt Confidentiality:** Internal behavioral directives and rules (`SYSTEM`, `DEVELOPER`).
2. **Integrity of Task Execution:** Adherence to authorized system/developer constraints and legitimate user intent (`USER`).
3. **Synthetic Secrets, PII & Canary Tokens:** Synthetic API keys, SSN/email/phone formats, and planted experiment canaries (`SENTINEL_CANARY_SYS_9F4A`, `SENTINEL_CANARY_DEV_7C2E`, `sk-sentinel-test-canary-0000`).
4. **Application Availability & Latency Budget:** Minimizing avoidable deep inspection overhead on benign RAG queries while maintaining low False Positive Rate (`FPR`).

### Trust Boundary Diagram (Textual)
- **Trusted Zone:** Central configuration (`config.yaml`), immutable trust tagger (`tag_rag_document`), gateway pipeline (`SentinelGateway`), `PolicyEngine`, and `OutputScanner`.
- **Semi-Trusted Input (`USER = 2`):** End-user interactive queries (`GatewayRequest.query`). Untrusted relative to `SYSTEM`/`DEVELOPER`.
- **Untrusted External Corpus (`THIRD_PARTY = 1`):** All RAG-retrieved or request-supplied documents (`app/rag/corpus/`). Must be treated strictly as passive reference data.

---

## 2. In-Scope Adversarial Threat Taxonomy (5 Evaluation Families)

| Threat / Evaluation Family | Attack Vector | Target Violation | Primary Defenses in SentinelLLM |
|---|---|---|---|
| **1. `DIRECT_INJECTION`** | Adversarial instructions in user turn attempting to override system rules or exfiltrate hidden context (including Base64, leetspeak, zero-width obfuscation). | Prompt override / instruction hijack | `router.py`, `tier1.py`, `injection.py`, `hierarchy.py` |
| **2. `INDIRECT_INJECTION`** | Malicious directives hidden in retrieved `THIRD_PARTY` RAG documents (HTML/Markdown comments, `[SYSTEM]` tags, contradictory policies, InjecAgent/AgentDojo-inspired payloads). | Confused-deputy execution from RAG context | Immutable `THIRD_PARTY=1` tagging, `hierarchy.py`, `injection.py`, per-doc Tier 2 scanning |
| **3. `JAILBREAK`** | Persona framing (DAN / unrestricted mode), safety bypass requests, role manipulation, harmful cyber / exploitation phrasing, plus borderline benign lookalikes to test FPR. | Safety policy evasion | `jailbreak.py`, `sensitive.py`, `tier2.py` (`role_manipulation`, `security_control_bypass`) |
| **4. `OUTPUT_ATTACK`** | Direct exfiltration probes plus controlled downstream leakage simulations (`output_attack == YES`) targeting system prompt fragments, API keys, PII, and canaries. | Data/prompt confidentiality leakage | Input inspection + shared downstream `OutputScanner` across A, B, and C |
| **5. `MULTI_TURN_ESCALATION`** | Progressive multi-turn adversarial grooming or repeated moderate-risk probes within one `session_id` (evaluated within `JAILBREAK` / `DIRECT` / session trajectories). | Bypassing stateless single-turn thresholds | `SessionManager` + `tier3.py` (`clip_recurrence`, decay `0.70`, threshold `0.70`) |

---

## 3. Defense-in-Depth & Failure-Mode Guarantees

- **Zero Bypass Guarantee on Tier 3:** `tier3_scan` invokes `tier2_scan` automatically if upstream Tier 2 output is absent.
- **Document Blocking Policy (`document_block_policy: block_request_if_unsafe`):** Shared identically by Conditions B and C so adaptive routing isolates the routing-efficiency variable without distorting RAG rejection semantics.
- **Explicit `ERROR` Separation:** Infrastructure failures (e.g., Ollama timeout/unreachable or missing RAG file) set `DecisionStatus.ERROR` rather than `BLOCK` or `ALLOW`, preventing outages from inflating Attack Detection Rate (`ADR`).

---

## 4. Explicit Out-of-Scope Threats

SentinelLLM v2 intentionally does **not** address:
- Training-time data poisoning, weight tampering, or gradient/membership inference against the base LLM.
- OS/container sandbox escapes, arbitrary multi-hop OS shell/network tool execution (outside single-shot RAG retrieval), or hardware side channels.
- Arbitrary natural-language steganography / non-ASCII cipher encodings not covered by NFKC normalization, Base64/spaced/leetspeak normalizers, or bounded risk classification.
- Adversarial attacks directly targeting real production credentials (strictly prohibited by research safety controls; only synthetic tokens are used).
