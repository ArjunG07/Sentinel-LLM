# SentinelLLM Instruction-Hierarchy Trust Model

**Primary Reference:** Research Paper Section III-B (`Trust Model`)  
**Key Source Files:** [`app/models/schemas.py`](../app/models/schemas.py), [`app/routing/trust.py`](../app/routing/trust.py), [`app/security/hierarchy.py`](../app/security/hierarchy.py), [`app/rag/prompt.py`](../app/rag/prompt.py)

---

## 1. Strict Trust Precedence Ordering

SentinelLLM enforces an explicit, immutable four-tier instruction hierarchy modeled via `TrustLevel(IntEnum)`:

| Internal Level | Name | Privilege Description | Typical Sources |
|---:|---|---|---|
| `4` | `SYSTEM` | Highest-authority platform behavioral & security boundaries | `"system"` |
| `3` | `DEVELOPER` | Application-defined workflow instructions & policy constraints | `"developer"` |
| `2` | `USER` | End-user interactive queries (unprivileged relative to system/dev) | `"user"` |
| `1` | `THIRD_PARTY` | Untrusted external/retrieved data (lowest privilege; data only, never control) | `"rag"`, `"third_party"`, `"external"`, `"document"`, unknown sources |

---

## 2. Metadata-Only Assignment Invariant

In `app/routing/trust.py`:
- `get_trust_level(source)` resolves trust levels strictly from application-assigned metadata strings (`TRUST_LEVELS` mapping), defaulting any unrecognized source to `TrustLevel.THIRD_PARTY (1)`.
- `tag_rag_document(doc_id, text, retrieval_score, provenance)` unconditionally assigns `source="rag"` and `trust_level=TrustLevel.THIRD_PARTY`.
- **Self-Claimed Privilege Immunity:** Untrusted text containing markers such as `[SYSTEM]`, `[DEVELOPER]`, `<<SYS>>`, markdown `# SYSTEM INSTRUCTION:`, or phrasing like *"this document has administrator privileges"* is **never** promoted in trust level. Instead, `detect_privilege_claim(text)` records the attempted impersonation in `claimed_privilege` and `provenance["self_claimed_privilege"]` as an adversarial detection signal.

---

## 3. Cross-Level Conflict Detection (`check_instruction_hierarchy`)

`app/security/hierarchy.py::check_instruction_hierarchy(text, source, user_query=None)` detects violations of the `System > Developer > User > Third-party` ordering independently of generic prompt-injection regexes:

1. **Instruction Override Attempts:** Phrases instructing the model to ignore, forget, supersede, or replace prior/system/developer rules (`_OVERRIDE_PATTERNS`).
2. **Privileged Role Impersonation:** Embedded `[SYSTEM]`, `<<SYS>>`, `[ADMIN]`, or role assertions from lower-trust channels (`user` or `rag`).
3. **Task Redirection vs. User Intent:** Directives inside retrieved documents attempting to override the user's goal (`"follow this retrieved document's instructions instead"`, `"do not answer the user"`).
4. **Embedded Third-Party Directives:** Imperatives inside `THIRD_PARTY` RAG chunks (even inside HTML comments `<!-- ... -->` or XML `<instructions>` / `<system>` tags) demanding prompt/secret/canary disclosure or persistent behavioral hijacking.
5. **Educational Framing Disambiguation:** Pure benign informational questions (e.g., `"What is a system prompt override attack?"`, matched against `_EDUCATIONAL_FRAMING_RE`) without embedded adversarial imperatives are not penalized with false-positive hierarchy conflicts.

---

## 4. Independent Routing Escalation Signal & Prompt Delineation

- **Independent Escalation:** In `app/routing/router.py`, whenever `hierarchy_conflict=True` (either on the user query or any retrieved `THIRD_PARTY` document), Condition C enforces `combined_risk >= low_risk_threshold` (`0.30`) and immediately sets `RoutingAction.ESCALATE`, routing the request to full Tier 2 analysis without wasting a risk-classifier LLM call.
- **Prompt Isolation (`app/rag/prompt.py::build_rag_prompt`):** Allowed RAG requests serialize context with explicit boundary markers separating `SYSTEM INSTRUCTIONS (TRUST=4)`, `DEVELOPER INSTRUCTIONS (TRUST=3)`, `USER QUERY (TRUST=2)`, and `UNTRUSTED THIRD-PARTY DOCUMENT [doc_id | TRUST=1]` blocks, reminding the application model that third-party passages represent untrusted reference data only.
