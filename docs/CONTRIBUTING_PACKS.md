# Community Domain Pack, Playbook & Tradecraft Contribution Guide (CF-068)

Kermion is designed so CTI, DFIR, SOC, Cloud, and Frontier AI Defense practitioners can extend its deterministic knowledge, playbooks, analytical frameworks, and telemetry adapters **without weakening core safety, anti-slop, or anti-conflation invariants**.

This guide defines the schema contracts, freshness gates, and mandatory verification checks for every community contribution.

---

## 1. What You Can Contribute

| Contribution Type | Location | Deterministic Contract |
| :--- | :--- | :--- |
| **Evergreen Threat-Class Playbook** | `src/kermion/tradecraft.py` | Must target a durable threat *class* (not a transient single-week campaign), specify pivot hierarchy (High-Signal vs Trap), ACH hypotheses (including Devil's Advocate), and required telemetry sources. |
| **Living MACO Malware Profile** | `src/kermion/tradecraft_data/malware_registry.json` | Must include `family`, `threat_class`, `aliases`, `last_verified_utc` (enforces **180-day `STALE_INTEL_WARNING`** freshness gate), `maco_config_fields`, `primary_pivots`, `traps_to_avoid`, and `mitre_attack_ids`. |
| **Vendor-Babel Alias Cluster** | `src/kermion/aliases.py` | Must cite at least 2 independent public vendor taxonomies (GTIG/Mandiant, Microsoft, CrowdStrike, Unit 42, ESET, MITRE ATT&CK, Malpedia) AND explicitly include `vendor_scope_notes` whenever vendor boundaries are non-transitive. |
| **Canonical Telemetry Adapter** | `src/kermion/telemetry/universal_ingest.py` | Must implement auto-detection (`detect_telemetry_adapter`), extract attacker observables separately from victim/internal assets, automatically mark internal hosts/emails as Bell-LaPadula `sensitive_tokens`, and route all untrusted strings through `SecurityPolicyEngine.quarantine_untrusted_text`. |
| **Custom Analytical Framework** | `src/kermion/frameworks.py` (or JSON spec) | Must evaluate strictly against grounded Dual-Graph `[F#]` facts and immutable `EvidenceReceipt` records—never ungrounded free-form claims. |
| **Defensive Domain Pack** | `src/kermion/packs/` | Must be **100% defensive** (strictly zero offensive exploit payloads, C2 builders, or bypass generators), register ATT&CK/ATLAS mappings, and ship synthetic positive + blue-team hard-negative eval fixtures. |

---

## 2. Mandatory Quality & Safety Gates (CI-Enforced)

Every pull request adding a playbook, malware profile, adapter, or domain pack MUST pass all 6 checks:

1. **Strict Python 3.11+ Syntax Compatibility:**
   - Include `from __future__ import annotations` in every new Python module.
   - Use `datetime.now(timezone.utc)` (never `datetime.UTC`, which breaks Python 3.11).
   - Validated automatically by `test_all_python_files_are_python_311_syntax_compatible`.
2. **Zero-Leakage Eval Discipline:**
   - Never copy strings from held-out eval benchmarks (`evals/`, `src/kermion/evals/datasets.py`) into training corpora or rule fixtures.
   - Any new detection or classifier addition must include **blue-team hard negatives** proving **`0.0%` false-positive rate** on legitimate SOC/IR/remediation workflows.
3. **180-Day Freshness Gate on Malware Profiles:**
   - Every entry in `malware_registry.json` requires a valid ISO-8601 `last_verified_utc`. Profiles older than 180 days automatically surface `STALE_INTEL_WARNING` rather than silently asserting outdated C2/config tradecraft.
4. **Anti-Circular Admiralty & Pivot Hygiene Discipline:**
   - Never assign Admiralty `A`/`B` reliability to unverified community OSINT scrapes.
   - Never recommend blocking shared CDNs, commercial VPS `/24` subnets, or SOHO ORB exit nodes; mark them `REROUTE` or `hunting_lead`.
5. **100% SQLite ↔ PostgreSQL 16 Storage Parity:**
   - If a contribution adds persistence methods to `DualGraphStore`, it MUST implement identical method names and parameter signatures in `PostgresDualGraphStore` (`src/kermion/storage_pg.py`) and update `sql/schema_postgres.sql` (enforced via `tests/test_postgres_parity_and_docker.py`).
6. **Zero Secret / Personal Path Hygiene:**
   - Use strictly synthetic RFC/non-production indicators and anonymized hostnames (`*.example`, `*.corp.local`, `45.133.1.x`). Never commit real customer telemetry, API keys, or local developer filesystem paths.

---

## 3. Contribution RFC Checklist

Before opening a Pull Request, run the full local validation suite:

```bash
# 1. Full unit, integration, formal invariant, and Python 3.11 AST suite
pytest -v

# 2. All benchmark tracks (A/B/C, D Replay, E Sidecar Ablation, F Misuse Evasion, G UNC Clustering)
kermion eval --track all
kermion eval --track replay
kermion eval --track sidecar_ablation
kermion eval --track misuse_evasion
kermion eval --track unc_clustering
kermion cluster-campaigns --benchmark

# 3. Go 1.22 Egress Proxy race & vet check (if proxy touched)
cd go/egress-proxy && go vet ./... && go test -race -v ./...
```

Submit your PR using [Conventional Commits](https://www.conventionalcommits.org/) (`feat(tradecraft): ...`, `feat(pack): ...`, `docs(pack): ...`) and link your positive + hard-negative test evidence in the PR description.
