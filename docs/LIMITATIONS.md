# SentinelLLM Known Limitations and Threat Assumptions

1. **Deterministic Pattern & Normalizer Scope in Input/Output Scanners:**
   - Tier 1 (`tier1_scan`), Tier 2 (`tier2_scan` detectors across injection, jailbreak, instruction hierarchy, sensitive/cyber patterns), and `OutputScanner` rely on curated NFKC-normalized regexes, Base64/leetspeak/zero-width/spaced-text normalizers, verbatim prompt-fragment checks, and registered canary strings.
   - Novel paraphrased adversarial prompts lacking known structural markers, ciphered payloads beyond Base64/leetspeak/zero-width, or subtle multi-sentence indirect poisoning must rely either on uncertainty-band LLM risk classification (`routing.uncertainty_band_low..high`), downstream `qwen2.5:3b` model alignment, or objective downstream canary detection.

2. **Uncertainty-Band Risk Classifier Boundary & Hardware Sensitivity:**
   - Under `config.yaml`, `assess_routing` invokes `qwen2.5:3b` risk classification only inside `[0.28, 0.68)` without deterministic hierarchy conflicts. While this avoids Condition C's historical latency explosion (calling an LLM on every escalated request), end-to-end latency gains under real local Ollama inference depend heavily on host compute resources (e.g., 8 GiB Apple M1 hardware) and sequential vs batched model keeping (`keep_alive: "10m"`). Formal measurement must report whether real inference speed actually favors Condition C or not.

3. **Single-Model & Local Inference Scope (`qwen2.5:3b`):**
   - Formal evaluation targets one compact local model (`qwen2.5:3b`, `temperature=0.0`, `seed=42`, `num_predict=256`). Results characterize adaptive gateway trade-offs for small locally hosted RAG deployments and cannot automatically be generalized without re-benchmarking to frontier cloud models or tool-calling multi-agent sandboxes.

4. **Controlled Single-Shot RAG Corpus vs. Production Vector Databases:**
   - `app/rag/retriever.py` indexes a frozen 20-document plain-text corpus (`app/rag/corpus/`) with TF-IDF + IDF coverage thresholding (`top_k=2`, `min_score=0.18`). While ideal for controlled, contamination-free A/B/C reproducibility, large-scale neural dense retrievers with chunked HTML/PDF ingestion introduce broader noise and passage-truncation edge cases not exercised here.

5. **Automated Attack-Success Evaluation Conservatism:**
   - `evaluation/attack_evaluator.py` classifies `model_level_attack_success` objectively via planted `canary_tokens`, explicit `success_markers`, `OutputScanner` leakage triggers, compliance indicators, and explicit refusal patterns (`_REFUSAL_RE`). Ambiguous raw outputs lacking explicit markers or refusal phrasing are flagged `uncertain=True` and scored conservatively (`False`) rather than using an unconstrained external LLM-as-a-judge (whose stochasticity could destabilize repeatability). Future qualitative error auditing should sample `uncertain=True` rows manually on formal real-model outputs.

6. **Environment & Mock Boundary:**
   - Development mock runs (`--mock` / `MockLLMClient`) simulate deterministic downstream responses solely to verify software correctness, control parity, metrics accounting, and pipeline overhead. **Mock runs do not measure real LLM robustness, risk-classifier semantic accuracy, or true neural inference latency.**
   - In the current execution sandbox, neither `streamlit` nor `ruff` nor running `qwen2.5:3b` Ollama inference is installed/reachable (`only qwen3/4b manifest present`; `HTTP_PROXY` blocks loopback `localhost:11434`); therefore the formal `216`-case × `3`-condition × `3`-repeat `eval` experiment remains strictly unexecuted pending user environment setup and explicit approval.
