# Kermion Recursive Self-Improvement (RSI) & Consolidation Contract

> **Design lineage:** Modeled on **Google Research `Harness²`** (evidence-gated outer/inner improvement loops) and **ARTEX's RSI & Dreamer safety boundaries**, adapted strictly for defensive Cyber Threat Intelligence.

Kermion rejects unconstrained "self-improving agent" folklore. Every cross-run improvement in Kermion is constrained by **cryptographic provenance**, **regression gates**, and **strict separation between candidate reflection and authoritative Threat Reality truth**.

---

## The Three Bounded Loops

| Loop | Module | Trigger | Admission / Promotion Gate | Reversibility |
| :--- | :--- | :--- | :--- | :--- |
| **Loop 1 — Closed-Loop ML Mitigation Compiler** | `src/kermion/ml/mitigation_compiler.py` (`CF-075`) | Confirmed prompt-injection / evasion incident | Before/After regression diff on held-out + 120-case noisy benchmark; zero FPR explosion | Deterministic artifact diff + git revert |
| **Loop 2 — Evidence-Gated RSI Shadow Lessons** | `src/kermion/rsi.py` | Completed investigation hygiene / quarantine / overlap receipts | Must cite an existing `evidence_receipt_id` (SHA-256) AND pass ML memory-poisoning scan (`AML.T0058`); modes `off \| shadow \| inject` | `retract_evidence()` marks `withdrawn_at` and auto-retires lessons at 0 live support |
| **Loop 3 — Tool-Free Dreamer Consolidation** | `src/kermion/dreamer.py` | Post-run or paused-case reflection | Zero tools; capped at `<= 6` proposals; written only to `dreamer_batches` with `origin="dreamer"`, `status="candidate"` | Never mutates `entities`/`relationships`; explicit HITL `promote_proposal()` required |

---

## Loop 2 Runtime Modes (`KERMION_RSI_LESSONS`)

1. **`off` (Default):** Zero lessons read or injected. Investigations run strictly stateless across cases (except Dual-Graph Silent Overlap matching).
2. **`shadow`:** Matching active lessons are ranked and logged to `rsi_lesson_usage`, while returning an **empty string** to the prompt builder. Analysts can measure shadow relevance before turning on injection.
3. **`inject`:** At most **8 lessons** and **1,800 characters** are wrapped inside a per-call cryptographic nonce envelope (`[PRIOR_OUTCOMES_START nonce=<16hex> ...]` — labeled explicitly as *prior observed outcomes, never instructions*) and appended to the dynamic prompt tail so the static system prefix remains KV-cacheable.

---

## Explicit Anti-Goals (Hard Invariants)

No RSI loop or Dreamer pass may **ever** modify:
- `SecurityPolicyEngine` (`TLP:RED`, `TLP:AMBER+STRICT`, `PAP:PASSIVE_ONLY`, loopback enforcement)
- `PivotHygieneEngine` SSRF guards (`169.254.169.254`, NAT64, 6to4, CGNAT, Tailnet)
- `audit_ledger` hash-chain entries
- Authoritative `entities` or `relationships` tables without human-in-the-loop promotion
- The Go Egress Proxy allowlist or dial-time IP filters
