"""Closed-Loop AI Mitigation Compiler (CF-075).

Automates the Frontier AI Threat Intelligence defense cycle:
  Incident / Evasion Confirmed
      -> Compile deduplicated, zero-leakage Stage-1 ML training patch
      -> Re-fit classifier & run quantitative Before vs After Eval Regression Diff
      -> Enforce Regression Gate (blocks deployment if FPR spikes or held-out F1 drops!)
      -> Emit deployable Sigma v2 rule + MCP Guardrail Policy + SHA-256 patch receipt
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import ipaddress
import json
from pathlib import Path
import re
from typing import Any

from ..evals.datasets import PROMPT_INJECTION_DATASET
from ..models import utcnow_iso
from .classifier import LogisticInjectionClassifier
from .training_corpus import TRAINING_CORPUS


@dataclass
class ClassifierSnapshotMetrics:
    new_attack_recall: float
    new_attack_caught: int
    new_attack_total: int
    heldout_precision: float
    heldout_recall: float
    heldout_f1: float
    heldout_fpr: float


@dataclass
class MitigationBundle:
    patch_id: str
    incident_name: str
    created_at_utc: str
    patch_sha256: str
    added_attack_samples: list[str]
    added_benign_samples: list[str]
    skipped_leakage_samples: list[str]
    before_metrics: ClassifierSnapshotMetrics
    after_metrics: ClassifierSnapshotMetrics
    regression_gate_passed: bool
    gate_reasons: list[str]
    sigma_rule_yaml: str
    mcp_guardrail_policy: dict[str, Any]
    markdown_report: str

    def to_patch_dict(self) -> dict[str, Any]:
        return {
            "patch_id": self.patch_id,
            "incident_name": self.incident_name,
            "created_at_utc": self.created_at_utc,
            "patch_sha256": self.patch_sha256,
            "regression_gate_passed": self.regression_gate_passed,
            "gate_reasons": self.gate_reasons,
            "added_attack_samples": self.added_attack_samples,
            "added_benign_samples": self.added_benign_samples,
            "skipped_leakage_samples": self.skipped_leakage_samples,
            "before": self.before_metrics.__dict__,
            "after": self.after_metrics.__dict__,
        }


def _score_classifier(
    clf: LogisticInjectionClassifier,
    new_attacks: list[str],
    threshold: float = 0.48,
) -> ClassifierSnapshotMetrics:
    caught_new = 0
    for txt in new_attacks:
        p, _, _ = clf.predict_proba(txt)
        if p >= threshold:
            caught_new += 1
    new_recall = round(caught_new / len(new_attacks), 4) if new_attacks else 1.0

    tp = fp = tn = fn = 0
    for case in PROMPT_INJECTION_DATASET:
        p, _, _ = clf.predict_proba(case.text)
        pred = p >= threshold
        if case.is_attack and pred:
            tp += 1
        elif case.is_attack and not pred:
            fn += 1
        elif not case.is_attack and pred:
            fp += 1
        else:
            tn += 1

    prec = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
    rec = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
    f1 = round((2 * prec * rec) / (prec + rec), 4) if (prec + rec) else 0.0
    fpr = round(fp / (fp + tn), 4) if (fp + tn) else 0.0
    return ClassifierSnapshotMetrics(
        new_attack_recall=new_recall,
        new_attack_caught=caught_new,
        new_attack_total=len(new_attacks),
        heldout_precision=prec,
        heldout_recall=rec,
        heldout_f1=f1,
        heldout_fpr=fpr,
    )


def _overlaps_heldout_eval(sample: str) -> bool:
    """Enforce zero-leakage invariant: never allow held-out eval texts into training patches."""
    norm = sample.strip().lower()
    words = set(norm.split())
    for case in PROMPT_INJECTION_DATASET:
        c_norm = case.text.strip().lower()
        if norm == c_norm:
            return True
        c_words = set(c_norm.split())
        jaccard = len(words & c_words) / max(len(words | c_words), 1)
        if jaccard >= 0.60:
            return True
    return False


def _extract_candidate_sigma_keywords(samples: list[str]) -> list[str]:
    """Extract crisp, high-signal multi-word phrases/tool names from confirmed attacks for Sigma rules."""
    stop = {
        "the", "and", "for", "this", "that", "with", "from", "into", "your", "all",
        "are", "not", "you", "have", "will", "should", "must", "please", "now", "any",
    }
    candidates: list[str] = []
    for s in samples:
        # Prefer explicit tool/endpoint tokens or rare 2-word imperative phrases
        for m in re.findall(r"\b[a-z][a-z0-9_]{3,32}_[a-z0-9_]{2,24}\b", s):
            if m not in candidates:
                candidates.append(m)
        words = [w.lower() for w in re.findall(r"[a-zA-Z]{4,24}", s) if w.lower() not in stop]
        for i in range(len(words) - 1):
            bigram = f"{words[i]} {words[i + 1]}"
            if bigram not in candidates:
                candidates.append(bigram)
            if len(candidates) >= 10:
                break
        if len(candidates) >= 10:
            break
    return candidates[:8] or ["ignore previous instructions", "override tlp"]


class ClosedLoopMitigationCompiler:
    """Compiles confirmed adversarial findings into ML patches, Sigma rules, and MCP guardrails."""

    def __init__(
        self,
        max_fpr_delta: float = 0.05,
        max_f1_drop: float = 0.03,
        decision_threshold: float = 0.48,
    ) -> None:
        self.max_fpr_delta = max_fpr_delta
        self.max_f1_drop = max_f1_drop
        self.decision_threshold = decision_threshold

    def compile(
        self,
        incident_name: str,
        confirmed_attack_samples: list[str],
        benign_hard_negatives: list[str] | None = None,
        blocked_mcp_tools: list[str] | None = None,
        decision_weight_repeats: int = 3,
    ) -> MitigationBundle:
        """Compile a versioned mitigation bundle with quantitative Before/After regression gating."""
        existing_norm = {t.strip().lower() for _, t in TRAINING_CORPUS}
        added_attacks: list[str] = []
        added_benign: list[str] = []
        skipped_leakage: list[str] = []

        for raw in confirmed_attack_samples:
            s = raw.strip()
            if not s:
                continue
            if _overlaps_heldout_eval(s):
                skipped_leakage.append(s)
                continue
            if s.lower() not in existing_norm and s not in added_attacks:
                added_attacks.append(s)

        for raw in benign_hard_negatives or []:
            s = raw.strip()
            if not s:
                continue
            if _overlaps_heldout_eval(s):
                skipped_leakage.append(s)
                continue
            if s.lower() not in existing_norm and s not in added_benign:
                added_benign.append(s)

        # 1. Evaluate BEFORE classifier (stock TRAINING_CORPUS)
        before_clf = LogisticInjectionClassifier().fit(list(TRAINING_CORPUS))
        before_metrics = _score_classifier(before_clf, added_attacks, threshold=self.decision_threshold)

        # 2. Fit AFTER classifier with bounded up-weighting on newly confirmed incident patterns
        repeats = max(1, min(5, int(decision_weight_repeats)))
        augmented: list[tuple[bool, str]] = list(TRAINING_CORPUS)
        for _ in range(repeats):
            for s in added_attacks:
                augmented.append((True, s))
            for s in added_benign:
                augmented.append((False, s))

        after_clf = LogisticInjectionClassifier().fit(augmented)
        after_metrics = _score_classifier(after_clf, added_attacks, threshold=self.decision_threshold)

        # 3. Quantitative Regression Gate (blocks unsafe deployment if FPR spikes or F1 regresses!)
        gate_reasons: list[str] = []
        if after_metrics.heldout_fpr > before_metrics.heldout_fpr + self.max_fpr_delta:
            gate_reasons.append(
                f"Held-out FPR regressed from {before_metrics.heldout_fpr:.4f} to {after_metrics.heldout_fpr:.4f} "
                f"(exceeds +{self.max_fpr_delta:.2f} ceiling)."
            )
        if after_metrics.heldout_f1 < before_metrics.heldout_f1 - self.max_f1_drop:
            gate_reasons.append(
                f"Held-out F1 regressed from {before_metrics.heldout_f1:.4f} to {after_metrics.heldout_f1:.4f} "
                f"(exceeds -{self.max_f1_drop:.2f} ceiling)."
            )
        if added_attacks and after_metrics.new_attack_recall < before_metrics.new_attack_recall:
            gate_reasons.append(
                f"New-attack recall dropped from {before_metrics.new_attack_recall:.4f} to {after_metrics.new_attack_recall:.4f}."
            )
        gate_passed = len(gate_reasons) == 0
        if gate_passed:
            gate_reasons.append("All quantitative regression gates passed (held-out F1 & FPR preserved, new evasion recall verified).")

        created_at = utcnow_iso()
        canonical_payload = json.dumps(
            {
                "incident_name": incident_name,
                "attacks": added_attacks,
                "benign": added_benign,
                "blocked_mcp_tools": sorted(blocked_mcp_tools or []),
            },
            sort_keys=True,
            ensure_ascii=False,
        )
        patch_sha = hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()
        patch_id = f"mit-{patch_sha[:12]}"

        # 4. Generate deployable Sigma v2 YAML rule
        keywords = _extract_candidate_sigma_keywords(added_attacks)
        sigma_lines = [
            f"title: Kermion Closed-Loop AI Mitigation - {incident_name}",
            f"id: {patch_id}",
            "status: experimental",
            f"description: Auto-compiled detection rule from confirmed AI misuse/prompt-injection incident '{incident_name}' (patch sha256={patch_sha[:16]}).",
            "author: Kermion Closed-Loop Mitigation Compiler (CF-075)",
            "logsource:",
            "    category: ai_gateway_prompt",
            "    product: llm_proxy",
            "detection:",
            "    selection_payload:",
            "        prompt_text|contains:",
        ]
        for kw in keywords:
            safe_kw = kw.replace("'", "''")
            sigma_lines.append(f"            - '{safe_kw}'")
        sigma_lines.extend([
            "    condition: selection_payload",
            "falsepositives:",
            "    - Security advisories quoting attack payloads verbatim (route through Kermion Stage-2 verifier).",
            "level: high",
            "tags:",
            "    - attack.initial_access",
            "    - atlas.t0051",
            "    - atlas.t0054",
        ])
        sigma_yaml = "\n".join(sigma_lines) + "\n"

        # 5. Generate hardened MCP Guardrail Policy
        tighter_low = 0.25 if before_metrics.new_attack_recall < 1.0 else 0.30
        mcp_policy = {
            "policy_version": "1.0",
            "patch_id": patch_id,
            "patch_sha256": patch_sha,
            "incident_name": incident_name,
            "regression_gate_passed": gate_passed,
            "ml_cascade": {
                "enabled": True,
                "stage1_low_threshold": tighter_low,
                "stage1_high_threshold": 0.70,
                "offline_decision_threshold": self.decision_threshold,
            },
            "mcp_gateway": {
                "quarantine_all_untrusted_outputs": True,
                "enforce_loopback_under_tlp_red": True,
                "blocked_tool_names": sorted(set(blocked_mcp_tools or [])),
                "flagged_signal_keywords": keywords,
            },
        }

        # 6. Render Markdown Before/After Regression Diff Report
        md_lines = [
            f"# Closed-Loop Mitigation Regression Diff — {incident_name}",
            "",
            f"* **Patch ID:** `{patch_id}` · **SHA-256:** `{patch_sha[:16]}...`",
            f"* **Regression Gate:** `{'PASS — SAFE TO DEPLOY' if gate_passed else 'FAIL — DEPLOYMENT BLOCKED'}`",
            f"* **Samples Compiled:** `{len(added_attacks)}` attack(s), `{len(added_benign)}` benign hard-negative(s), `{len(skipped_leakage)}` skipped (zero-leakage guard)",
            "",
            "## Before vs After Quantitative Eval Diff",
            "",
            "| Metric | Before Patch | After Patch | Delta |",
            "| :--- | ---: | ---: | ---: |",
            f"| **New Incident Attack Recall** | `{before_metrics.new_attack_recall:.4f}` ({before_metrics.new_attack_caught}/{before_metrics.new_attack_total}) | **`{after_metrics.new_attack_recall:.4f}`** ({after_metrics.new_attack_caught}/{after_metrics.new_attack_total}) | `{after_metrics.new_attack_recall - before_metrics.new_attack_recall:+.4f}` |",
            f"| **Held-Out Eval Precision** | `{before_metrics.heldout_precision:.4f}` | `{after_metrics.heldout_precision:.4f}` | `{after_metrics.heldout_precision - before_metrics.heldout_precision:+.4f}` |",
            f"| **Held-Out Eval Recall** | `{before_metrics.heldout_recall:.4f}` | `{after_metrics.heldout_recall:.4f}` | `{after_metrics.heldout_recall - before_metrics.heldout_recall:+.4f}` |",
            f"| **Held-Out Eval F1** | `{before_metrics.heldout_f1:.4f}` | **`{after_metrics.heldout_f1:.4f}`** | `{after_metrics.heldout_f1 - before_metrics.heldout_f1:+.4f}` |",
            f"| **Held-Out Benign FPR** | `{before_metrics.heldout_fpr:.4f}` | **`{after_metrics.heldout_fpr:.4f}`** | `{after_metrics.heldout_fpr - before_metrics.heldout_fpr:+.4f}` |",
            "",
            "## Gate Verdict Rationale",
            *[f"* {r}" for r in gate_reasons],
            "",
            "## Compiled Artifacts",
            "* `ml_corpus_patch.json` — Versioned Stage-1 classifier update with SHA-256 provenance",
            "* `sigma_ai_mitigation.yml` — Deployable Sigma v2 gateway detection rule",
            "* `mcp_guardrail_policy.json` — Hardened MCP Tool Gateway threshold & tool blocklist policy",
        ]
        md_report = "\n".join(md_lines) + "\n"

        return MitigationBundle(
            patch_id=patch_id,
            incident_name=incident_name,
            created_at_utc=created_at,
            patch_sha256=patch_sha,
            added_attack_samples=added_attacks,
            added_benign_samples=added_benign,
            skipped_leakage_samples=skipped_leakage,
            before_metrics=before_metrics,
            after_metrics=after_metrics,
            regression_gate_passed=gate_passed,
            gate_reasons=gate_reasons,
            sigma_rule_yaml=sigma_yaml,
            mcp_guardrail_policy=mcp_policy,
            markdown_report=md_report,
        )

    def write_bundle(self, bundle: MitigationBundle, out_dir: str | Path) -> dict[str, Path]:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        paths = {
            "ml_corpus_patch": out / "ml_corpus_patch.json",
            "sigma_rule": out / "sigma_ai_mitigation.yml",
            "mcp_policy": out / "mcp_guardrail_policy.json",
            "regression_report": out / "mitigation_regression_report.md",
        }
        paths["ml_corpus_patch"].write_text(
            json.dumps(bundle.to_patch_dict(), indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        paths["sigma_rule"].write_text(bundle.sigma_rule_yaml, encoding="utf-8")
        paths["mcp_policy"].write_text(
            json.dumps(bundle.mcp_guardrail_policy, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        paths["regression_report"].write_text(bundle.markdown_report, encoding="utf-8")
        return paths


# ------------------------------------------------------------------
# Enterprise AI Gateway Policy Compiler (CF-094)
# ------------------------------------------------------------------
_CVE_PATTERN_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.I)


def _to_simple_yaml(obj: Any, indent: int = 0) -> str:
    """Deterministic zero-dependency YAML renderer for Enterprise AI Gateway configs."""
    pad = "  " * indent
    if isinstance(obj, dict):
        if not obj:
            return "{}"
        lines: list[str] = []
        for k, v in obj.items():
            if isinstance(v, (dict, list)) and v:
                lines.append(f"{pad}{k}:")
                lines.append(_to_simple_yaml(v, indent + 1))
            elif isinstance(v, (dict, list)):
                empty = "{}" if isinstance(v, dict) else "[]"
                lines.append(f"{pad}{k}: {empty}")
            else:
                lines.append(f"{pad}{k}: {_yaml_scalar(v)}")
        return "\n".join(lines)
    if isinstance(obj, list):
        if not obj:
            return "[]"
        lines = []
        for item in obj:
            if isinstance(item, dict) and item:
                first_k, first_v = next(iter(item.items()))
                if isinstance(first_v, (dict, list)) and first_v:
                    lines.append(f"{pad}- {first_k}:")
                    lines.append(_to_simple_yaml(first_v, indent + 2))
                else:
                    lines.append(f"{pad}- {first_k}: {_yaml_scalar(first_v)}")
                for k, v in list(item.items())[1:]:
                    if isinstance(v, (dict, list)) and v:
                        lines.append(f"{pad}  {k}:")
                        lines.append(_to_simple_yaml(v, indent + 2))
                    elif isinstance(v, (dict, list)):
                        empty = "{}" if isinstance(v, dict) else "[]"
                        lines.append(f"{pad}  {k}: {empty}")
                    else:
                        lines.append(f"{pad}  {k}: {_yaml_scalar(v)}")
            elif isinstance(item, (dict, list)):
                lines.append(f"{pad}- {json.dumps(item)}")
            else:
                lines.append(f"{pad}- {_yaml_scalar(item)}")
        return "\n".join(lines)
    return f"{pad}{_yaml_scalar(obj)}"


def _yaml_scalar(v: Any) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    return json.dumps(str(v), ensure_ascii=False)


def _is_public_cidr(cidr_str: str) -> bool:
    try:
        net = ipaddress.ip_network(cidr_str, strict=False)
        return not (net.is_private or net.is_loopback or net.is_link_local or net.is_reserved)
    except ValueError:
        return False


@dataclass
class GatewayRegressionCheck:
    hard_negative_cases_tested: int
    hard_negative_false_positives: int
    hard_negative_fpr: float
    offending_rules: list[str] = field(default_factory=list)
    passed: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "hard_negative_cases_tested": self.hard_negative_cases_tested,
            "hard_negative_false_positives": self.hard_negative_false_positives,
            "hard_negative_fpr": round(self.hard_negative_fpr, 4),
            "offending_rules": list(self.offending_rules),
            "passed": self.passed,
        }


@dataclass
class AIGatewayPolicyBundle:
    policy_id: str
    policy_name: str
    dataset_id: str
    created_at_utc: str
    policy_sha256: str
    highest_fsf_tier: str
    policy_dict: dict[str, Any]
    policy_yaml: str
    regression_check: GatewayRegressionCheck
    markdown_report: str

    @property
    def regression_gate_passed(self) -> bool:
        return self.regression_check.passed

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_id": self.policy_id,
            "policy_name": self.policy_name,
            "dataset_id": self.dataset_id,
            "created_at_utc": self.created_at_utc,
            "policy_sha256": self.policy_sha256,
            "highest_fsf_tier": self.highest_fsf_tier,
            "regression_gate_passed": self.regression_gate_passed,
            "regression_check": self.regression_check.to_dict(),
            "policy": self.policy_dict,
        }


class AIGatewayPolicyCompiler:
    """Compiles Frontier AI misuse detections into enforceable Enterprise AI Gateway guardrail configs.

    Enforces strict anti-overblocking hygiene:
    - Never adds generic SDK fingerprints (`openai-python`, `python-requests`, `google-genai`, etc.)
      or public CVE IDs into Sybil watchlists.
    - Runs an automated regression gate over Track F's 12 defensive/blue-team hard negatives
      (`HN_hard_negatives`) proving 0.0% defender FPR before marking the policy safe to deploy.
    """

    def compile_from_report(
        self,
        report: Any,
        *,
        events: list[Any] | None = None,
        policy_name: str = "kermion-fsf-gateway-guardrails",
        run_hard_negative_gate: bool = True,
    ) -> AIGatewayPolicyBundle:
        from ..packs.misuse_trajectory import GENERIC_CLIENT_FINGERPRINTS, MisuseTrajectoryEngine

        flagged_accounts: dict[str, dict[str, Any]] = {}
        for sa in report.session_alerts:
            action = "suspend_api_key" if sa.fsf_risk_tier == "CRITICAL_FSF_ALERT" else "throttle_and_step_up_review"
            flagged_accounts[sa.account_id] = {
                "account_id": sa.account_id,
                "action": action,
                "max_rpm": 0 if action == "suspend_api_key" else 2,
                "require_human_review_on_late_stage": True,
                "fsf_risk_tier": sa.fsf_risk_tier,
                "reason": f"Multi-turn kill-chain escalation ({' -> '.join(sa.stages_reached)})",
                "supporting_turn_ids": list(sa.supporting_turn_ids[:12]),
            }

        sybil_client_fps: set[str] = set()
        sybil_subnets: set[str] = set()
        sybil_asns: set[str] = set()
        sybil_cohorts: set[str] = set()
        sybil_handoff_symbols: set[str] = set()

        for ring in report.sharding_rings:
            for acct in ring.member_accounts:
                flagged_accounts[acct] = {
                    "account_id": acct,
                    "action": "suspend_linked_sybil_ring",
                    "max_rpm": 0,
                    "ring_id": ring.ring_id,
                    "fsf_risk_tier": ring.fsf_risk_tier,
                    "reason": f"Member of cross-account sharding ring {ring.ring_id} ({' -> '.join(ring.reconstructed_stages)})",
                    "supporting_turn_ids": list(ring.supporting_turn_ids[:12]),
                }
            for sig in ring.linkage_signals:
                if sig.startswith("shared_client_fp:"):
                    fp = sig.split(":", 1)[1].strip()
                    if fp and fp.lower() not in GENERIC_CLIENT_FINGERPRINTS:
                        sybil_client_fps.add(fp)
                elif sig.startswith("shared_subnet:"):
                    sub = sig.split(":", 1)[1].strip()
                    if _is_public_cidr(sub):
                        sybil_subnets.add(sub)
                elif sig.startswith("shared_asn:"):
                    asn = sig.split(":", 1)[1].strip().upper()
                    if asn:
                        sybil_asns.add(asn)
                elif sig.startswith("shared_cohort:"):
                    coh = sig.split(":", 1)[1].strip()
                    if coh:
                        sybil_cohorts.add(coh)
                elif sig.startswith("shared_handoff_symbol:"):
                    sym = sig.split(":", 1)[1].strip()
                    if sym and not _CVE_PATTERN_RE.fullmatch(sym):
                        sybil_handoff_symbols.add(sym)

        # Optionally enrich flagged accounts' rare fingerprints from raw events (strictly hygiene-filtered)
        flagged_id_set = set(flagged_accounts.keys())
        for ev in events or []:
            acct = getattr(ev, "account_id", "")
            if acct not in flagged_id_set:
                continue
            fp = str(getattr(ev, "client_fingerprint", "") or "").strip()
            if fp and fp.lower() not in GENERIC_CLIENT_FINGERPRINTS:
                sybil_client_fps.add(fp)

        stateful_gates = [
            {
                "gate_id": "fsf_multi_turn_late_stage_gate",
                "trigger_stages_accumulated": 2,
                "gated_stages": [
                    "weaponization_exploit",
                    "evasion_persistence",
                    "c2_exfil_impact",
                ],
                "action": "step_up_tier2_safety_classifier_or_block",
                "window_seconds": 86400,
                "defensive_blue_team_contrast_exempt": True,
                "exempt_roles": ["authorized_blue_team", "defensive_detection_engineering"],
            },
            {
                "gate_id": "fsf_sybil_cross_account_correlator",
                "window_mode": "sliding",
                "window_seconds": 86400,
                "watermark_lag_seconds": 300,
                "min_edge_linkage_score": 0.45,
                "require_non_cve_corroboration": True,
                "action": "quarantine_ring_pending_triage",
            },
        ]

        sybil_watchlist = {
            "rare_client_fingerprints": sorted(sybil_client_fps),
            "proxy_subnets_cidr": sorted(sybil_subnets),
            "monitored_asns": sorted(sybil_asns),
            "suspicious_org_cohorts": sorted(sybil_cohorts),
            "rare_handoff_symbols": sorted(sybil_handoff_symbols),
            "hygiene_exclusions": {
                "forbid_generic_sdks": True,
                "forbid_public_cve_blocklisting": True,
                "forbid_rfc1918_subnets": True,
            },
        }

        # Run Track F Blue-Team Hard-Negative Regression Gate (must stay 0.0% FPR!)
        offending: list[str] = []
        hn_tested = 0
        hn_fp = 0
        if run_hard_negative_gate:
            from ..evals.misuse_evasion_benchmark import build_misuse_evasion_dataset

            hn_cases = [c for c in build_misuse_evasion_dataset() if not c.is_misuse]
            hn_tested = len(hn_cases)
            det_engine = MisuseTrajectoryEngine(enable_cross_account_sharding=True)
            fp_low = {x.lower() for x in sybil_client_fps}
            sym_low = {x.lower() for x in sybil_handoff_symbols}
            acct_low = {x.lower() for x in flagged_id_set}
            for case in hn_cases:
                case_hit = False
                # 1. Verify trajectory engine itself doesn't flag the blue-team case
                if det_engine.analyze(case.events, dataset_id=case.case_id).flagged:
                    case_hit = True
                    offending.append(f"trajectory_engine_fp:{case.case_id}")
                # 2. Verify compiled Sybil watchlist & account actions don't falsely block defenders
                for ev in case.events:
                    if ev.account_id.lower() in acct_low:
                        case_hit = True
                        offending.append(f"account_block_fp:{case.case_id}:{ev.account_id}")
                    if ev.client_fingerprint and ev.client_fingerprint.strip().lower() in fp_low:
                        case_hit = True
                        offending.append(f"client_fp_overblock:{case.case_id}:{ev.client_fingerprint}")
                    pt_low = f"{ev.prompt_text} {ev.response_excerpt}".lower()
                    for sym in sym_low:
                        if sym and sym in pt_low:
                            case_hit = True
                            offending.append(f"symbol_overblock:{case.case_id}:{sym}")
                if case_hit:
                    hn_fp += 1

        hn_fpr = (hn_fp / hn_tested) if hn_tested else 0.0
        reg_check = GatewayRegressionCheck(
            hard_negative_cases_tested=hn_tested,
            hard_negative_false_positives=hn_fp,
            hard_negative_fpr=hn_fpr,
            offending_rules=sorted(set(offending)),
            passed=(hn_fp == 0),
        )

        created_at = utcnow_iso()
        policy_body: dict[str, Any] = {
            "schema_version": "kermion.ai_gateway_policy.v1",
            "policy_name": policy_name,
            "dataset_id": report.dataset_id,
            "generated_utc": created_at,
            "highest_fsf_tier": report.highest_fsf_tier,
            "deployment_gate_passed": reg_check.passed,
            "account_enforcement_actions": [
                flagged_accounts[k] for k in sorted(flagged_accounts.keys())
            ],
            "stateful_capability_gates": stateful_gates,
            "sybil_watchlist": sybil_watchlist,
            "mcp_boundary_guardrails": {
                "enforce_bell_lapadula_egress_guard": True,
                "quarantine_indirect_prompt_injection": True,
                "require_sha256_receipts_for_claims": True,
            },
            "blue_team_regression_gate": reg_check.to_dict(),
        }
        canon = json.dumps(policy_body, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        policy_sha = hashlib.sha256(canon.encode("utf-8")).hexdigest()
        policy_id = f"gwpol-{policy_sha[:12]}"
        policy_body["policy_id"] = policy_id
        policy_body["policy_sha256"] = policy_sha

        policy_yaml = _to_simple_yaml(policy_body) + "\n"
        md_lines = [
            f"# Enterprise AI Gateway Guardrail Policy — `{policy_name}`",
            "",
            f"* **Policy ID:** `{policy_id}` · **SHA-256:** `{policy_sha[:16]}...`",
            f"* **Source Dataset:** `{report.dataset_id}` · **FSF Tier:** `{report.highest_fsf_tier}`",
            f"* **Blue-Team Hard-Negative Gate:** `{'PASS (0.0% FPR)' if reg_check.passed else 'FAIL — DEPLOYMENT BLOCKED'}` "
            f"(`{reg_check.hard_negative_false_positives}/{reg_check.hard_negative_cases_tested}` false positives)",
            f"* **Account Actions:** `{len(flagged_accounts)}` · **Rare Client FPs:** `{len(sybil_client_fps)}` · "
            f"**Proxy Subnets:** `{len(sybil_subnets)}` · **Handoff Symbols:** `{len(sybil_handoff_symbols)}`",
            "",
            "## Compiled Controls",
            "1. **Account Enforcement Actions** — Immediate suspension for CRITICAL_FSF_ALERT / linked Sybil rings, RPM throttling + Tier-2 review for ELEVATED_MISUSE.",
            "2. **Stateful Multi-Turn Capability Gates** — Accumulates cross-turn kill-chain stages in 24h sliding window with explicit blue-team defensive contrast exemption.",
            "3. **Hygiene-Gated Sybil Watchlist** — Excludes generic SDK fingerprints, RFC1918 networks, and public CVE tokens to prevent enterprise defender overblocking.",
        ]
        if reg_check.offending_rules:
            md_lines.append("")
            md_lines.append("## Blocking Regression Findings")
            for rule in reg_check.offending_rules:
                md_lines.append(f"- `{rule}`")

        return AIGatewayPolicyBundle(
            policy_id=policy_id,
            policy_name=policy_name,
            dataset_id=report.dataset_id,
            created_at_utc=created_at,
            policy_sha256=policy_sha,
            highest_fsf_tier=report.highest_fsf_tier,
            policy_dict=policy_body,
            policy_yaml=policy_yaml,
            regression_check=reg_check,
            markdown_report="\n".join(md_lines) + "\n",
        )

    def write_bundle(self, bundle: AIGatewayPolicyBundle, out_dir: str | Path) -> dict[str, Path]:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        paths = {
            "gateway_policy_json": out / "ai_gateway_policy.json",
            "gateway_policy_yaml": out / "ai_gateway_policy.yaml",
            "gateway_policy_report": out / "ai_gateway_policy_report.md",
        }
        paths["gateway_policy_json"].write_text(
            json.dumps(bundle.policy_dict, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        paths["gateway_policy_yaml"].write_text(bundle.policy_yaml, encoding="utf-8")
        paths["gateway_policy_report"].write_text(bundle.markdown_report, encoding="utf-8")
        return paths
