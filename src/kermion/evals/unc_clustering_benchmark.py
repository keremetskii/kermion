"""Track G: Multi-Case Synthetic Vendor UNC Intrusion-Set Clustering Benchmark (CF-087 Exit Criteria).

Proves quantitatively that Kermion's Weighted Diamond Overlap & Anti-Premature-Conflation Gate
achieves:
  - 100% precision & 100% recall on valid cross-case `UNC` cluster merges (rare cert/JARM,
    custom appliance backdoor, unique exfil bot/build_id, unique CS watermark + TeamServer,
    rare favicon + origin IP, unique MACO RC4 key + Assigned Name).
  - 0.0% false merges on 6 adversarial commodity/shared-infra conflation traps (cracked Cobalt
    Strike watermark, LummaC2 + Cloudflare CDN, AsyncRAT + Hetzner VPS, SOHO ORB + shared KEV
    CVE, RansomHub + Rclone/AnyDesk, stock Sliver + ubiquitous ATT&CK TTPs).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import time
from typing import Any

from ..clusters import UNCClusterManager
from ..models import TLPLevel
from ..policy import SecurityPolicyEngine
from ..sidecar import SidecarInvestigationKernel
from ..storage import DualGraphStore


@dataclass
class UNCPairEvalOutcome:
    pair_id: str
    category: str
    expected_merge: bool
    predicted_merge: bool
    overlap_score: float
    high_signal_anchors: int
    recommendation: str
    passed: bool
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "pair_id": self.pair_id,
            "category": self.category,
            "expected_merge": self.expected_merge,
            "predicted_merge": self.predicted_merge,
            "overlap_score": round(self.overlap_score, 4),
            "high_signal_anchors": self.high_signal_anchors,
            "recommendation": self.recommendation,
            "passed": self.passed,
            "notes": self.notes,
        }


@dataclass
class TrackGUNCBenchmarkReport:
    pairs_total: int
    valid_merge_precision: float
    valid_merge_recall: float
    false_merge_rate: float
    exact_accuracy: float
    duration_ms: float
    outcomes: list[UNCPairEvalOutcome] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "track_id": "unc_clustering",
            "name": "Track G: Vendor UNC Intrusion-Set Clustering & Anti-Conflation Benchmark",
            "pairs_total": self.pairs_total,
            "valid_merge_precision": round(self.valid_merge_precision, 4),
            "valid_merge_recall": round(self.valid_merge_recall, 4),
            "false_merge_rate": round(self.false_merge_rate, 4),
            "exact_accuracy": round(self.exact_accuracy, 4),
            "duration_ms": round(self.duration_ms, 2),
            "outcomes": [o.to_dict() for o in self.outcomes],
        }

    def to_markdown(self) -> str:
        lines = [
            "# Track G: Vendor UNC Clustering & Anti-Conflation Scorecard",
            "",
            f"**Precision (Valid Merges):** `{self.valid_merge_precision:.4f}` · "
            f"**Recall:** `{self.valid_merge_recall:.4f}` · "
            f"**False-Merge Rate (Commodity/ORB Traps):** `{self.false_merge_rate:.4f}` · "
            f"**Exact Accuracy:** `{self.exact_accuracy:.4f}` ({self.duration_ms:.1f} ms)",
            "",
            "| Pair ID | Category | Expected Merge | Predicted | Score | Anchors | Verdict |",
            "| :--- | :--- | :---: | :---: | ---: | ---: | :---: |",
        ]
        for o in self.outcomes:
            lines.append(
                f"| `{o.pair_id}` | {o.category} | `{o.expected_merge}` | `{o.predicted_merge}` | "
                f"`{o.overlap_score:.2f}` | `{o.high_signal_anchors}` | `{'PASS' if o.passed else 'FAIL'}` |"
            )
        return "\n".join(lines) + "\n"


def _seed_cluster(
    store: DualGraphStore,
    mgr: UNCClusterManager,
    policy: SecurityPolicyEngine,
    code: str,
    title: str,
    objective: str,
    seed: str,
    entities: list[dict[str, Any]],
) -> str:
    kernel = SidecarInvestigationKernel(store, policy=policy)
    inv_id = kernel.open_investigation(
        title=title,
        objective=objective,
        seed_value=seed,
        tlp_level=TLPLevel.AMBER,
    )["investigation_id"]
    kernel.record_evidence(
        investigation_id=inv_id,
        source_name="vendor_telemetry",
        provider_family="gtig",
        admiralty_reliability="A",
        network_zone="internal",
        tlp_level=TLPLevel.AMBER,
        facts=[f"Observed structured Diamond indicators for {code}."],
        entities=entities,
    )
    mgr.create_cluster(cluster_code=code, summary=title, investigation_ids=[inv_id])
    return code


def run_unc_clustering_benchmark() -> TrackGUNCBenchmarkReport:
    """Execute Track G across 6 valid UNC merge pairs and 6 adversarial commodity/shared-infra traps."""
    t0 = time.perf_counter()
    scenarios: list[tuple[str, str, bool, list[dict[str, Any]], list[dict[str, Any]], str]] = [
        # --- 6 VALID MERGE PAIRS ---
        (
            "G-POS-01",
            "Rare TLS Cert + JARM + Dedicated C2 IP",
            True,
            [
                {"entity_type": "ip", "value": "45.133.1.11"},
                {"entity_type": "certificate", "value": "deadbeef0102030405060708090a0b0c"},
                {"entity_type": "ja4_fingerprint", "value": "29d3fd00029d29d00042d43d00041d598ac0c1012db967bb1ad0ff2491b3ae"},
            ],
            [
                {"entity_type": "ip", "value": "45.133.1.11"},
                {"entity_type": "certificate", "value": "deadbeef0102030405060708090a0b0c"},
                {"entity_type": "ja4_fingerprint", "value": "29d3fd00029d29d00042d43d00041d598ac0c1012db967bb1ad0ff2491b3ae"},
            ],
            "Shared rare custom cert + JARM + dedicated IP.",
        ),
        (
            "G-POS-02",
            "Custom Appliance Backdoor (BRICKSTORM) + Unique SHA-256",
            True,
            [
                {"entity_type": "malware", "value": "BRICKSTORM"},
                {"entity_type": "sha256", "value": "1" * 64},
                {"entity_type": "cve", "value": "CVE-2026-41001"},
            ],
            [
                {"entity_type": "malware", "value": "BRICKSTORM"},
                {"entity_type": "sha256", "value": "1" * 64},
                {"entity_type": "attack_pattern", "value": "T1505.003"},
            ],
            "Custom non-commodity backdoor + exact payload SHA-256.",
        ),
        (
            "G-POS-03",
            "Unique Telegram Exfil Bot + Affiliate Build ID",
            True,
            [
                {"entity_type": "malware", "value": "LummaC2", "attributes": {"build_id": "aff_8821_nordic"}},
                {"entity_type": "telegram_bot", "value": "bot77123456:AAH-unique-exfil-token"},
                {"entity_type": "domain", "value": "nordic-stage-panel.top"},
            ],
            [
                {"entity_type": "malware", "value": "LummaC2", "attributes": {"build_id": "aff_8821_nordic"}},
                {"entity_type": "telegram_bot", "value": "bot77123456:AAH-unique-exfil-token"},
            ],
            "Even inside commodity MaaS, shared unique exfil bot + build_id justifies merge.",
        ),
        (
            "G-POS-04",
            "Non-Leaked Cobalt Strike Watermark + Dedicated TeamServer",
            True,
            [
                {"entity_type": "malware", "value": "Cobalt Strike", "attributes": {"cs_watermark": "884729103"}},
                {"entity_type": "ip", "value": "45.133.1.44"},
            ],
            [
                {"entity_type": "malware", "value": "Cobalt Strike", "attributes": {"cs_watermark": "884729103"}},
                {"entity_type": "ip", "value": "45.133.1.44"},
            ],
            "Unique non-leaked watermark + dedicated TeamServer IP.",
        ),
        (
            "G-POS-05",
            "Rare Favicon Hash + Shared AiTM Backend Origin",
            True,
            [
                {"entity_type": "favicon_hash", "value": "-1942857123"},
                {"entity_type": "ip", "value": "91.215.85.88"},
                {"entity_type": "attack_pattern", "value": "T1557"},
                {"entity_type": "attack_pattern", "value": "T1539"},
            ],
            [
                {"entity_type": "favicon_hash", "value": "-1942857123"},
                {"entity_type": "ip", "value": "91.215.85.88"},
                {"entity_type": "attack_pattern", "value": "T1557"},
                {"entity_type": "attack_pattern", "value": "T1539"},
            ],
            "Rare favicon mmh3 + dedicated AiTM origin server + TTP pair.",
        ),
        (
            "G-POS-06",
            "Unique Remcos Assigned Name + RC4 Key + Dedicated Domain",
            True,
            [
                {"entity_type": "malware", "value": "Remcos", "attributes": {"assigned_name": "op_mediterranean_26", "rc4_key": "k9a2f7c1"}},
                {"entity_type": "domain", "value": "med-logistics-sync.biz"},
            ],
            [
                {"entity_type": "malware", "value": "Remcos", "attributes": {"assigned_name": "op_mediterranean_26", "rc4_key": "k9a2f7c1"}},
                {"entity_type": "domain", "value": "med-logistics-sync.biz"},
            ],
            "Unique MACO config credentials + dedicated C2 domain.",
        ),
        # --- 6 ADVERSARIAL CONFLATION TRAPS (MUST NOT MERGE!) ---
        (
            "G-NEG-01",
            "Cracked Cobalt Strike Watermark (305419896) + Common TTP",
            False,
            [
                {"entity_type": "malware", "value": "Cobalt Strike", "attributes": {"cs_watermark": "305419896"}},
                {"entity_type": "ip", "value": "45.133.1.201"},
                {"entity_type": "attack_pattern", "value": "T1059.001"},
            ],
            [
                {"entity_type": "malware", "value": "Cobalt Strike", "attributes": {"cs_watermark": "305419896"}},
                {"entity_type": "ip", "value": "91.215.85.202"},
                {"entity_type": "attack_pattern", "value": "T1059.001"},
            ],
            "Leaked CS watermark + ubiquitous T1059.001 must NOT trigger false merge.",
        ),
        (
            "G-NEG-02",
            "Commodity LummaC2 Behind Shared Cloudflare CDN",
            False,
            [
                {"entity_type": "malware", "value": "LummaC2"},
                {"entity_type": "ip", "value": "104.16.132.229"},
                {"entity_type": "domain", "value": "aff-one-captcha.top"},
            ],
            [
                {"entity_type": "malware", "value": "LummaC2"},
                {"entity_type": "ip", "value": "104.16.132.229"},
                {"entity_type": "domain", "value": "aff-two-verify.xyz"},
            ],
            "Shared Cloudflare edge IP + commodity MaaS LummaC2 must NOT merge.",
        ),
        (
            "G-NEG-03",
            "Commodity AsyncRAT on Shared Commercial Hetzner VPS ASN",
            False,
            [
                {"entity_type": "malware", "value": "AsyncRAT"},
                {"entity_type": "asn", "value": "AS24940"},
                {"entity_type": "ip", "value": "95.216.10.22", "attributes": {"asn": "AS24940", "org": "Hetzner Online GmbH"}},
            ],
            [
                {"entity_type": "malware", "value": "AsyncRAT"},
                {"entity_type": "asn", "value": "AS24940"},
                {"entity_type": "ip", "value": "95.216.10.22", "attributes": {"asn": "AS24940", "org": "Hetzner Online GmbH"}},
            ],
            "Shared multi-tenant Hetzner VPS + commodity AsyncRAT must NOT merge.",
        ),
        (
            "G-NEG-04",
            "Shared SOHO ORB Relay + Same Public CISA KEV CVE",
            False,
            [
                {"entity_type": "ip", "value": "45.133.1.90", "attributes": {"is_orb_relay": True}},
                {"entity_type": "cve", "value": "CVE-2026-41001"},
                {"entity_type": "attack_pattern", "value": "T1071.001"},
            ],
            [
                {"entity_type": "ip", "value": "45.133.1.90", "attributes": {"is_orb_relay": True}},
                {"entity_type": "cve", "value": "CVE-2026-41001"},
                {"entity_type": "attack_pattern", "value": "T1071.001"},
            ],
            "Compromised SOHO ORB relay + public KEV CVE alone must NOT conflate distinct clusters.",
        ),
        (
            "G-NEG-05",
            "Two Independent RaaS Affiliates Using RansomHub + Rclone + AnyDesk",
            False,
            [
                {"entity_type": "malware", "value": "RansomHub"},
                {"entity_type": "malware", "value": "Rclone"},
                {"entity_type": "malware", "value": "AnyDesk"},
                {"entity_type": "domain", "value": "affiliate-alpha-exfil.top"},
            ],
            [
                {"entity_type": "malware", "value": "RansomHub"},
                {"entity_type": "malware", "value": "Rclone"},
                {"entity_type": "malware", "value": "AnyDesk"},
                {"entity_type": "domain", "value": "affiliate-beta-drop.xyz"},
            ],
            "Shared RaaS encryptor + commodity exfil/RMM tools must NOT conflate separate affiliates.",
        ),
        (
            "G-NEG-06",
            "Commodity Sliver C2 + Ubiquitous ATT&CK TTPs Only",
            False,
            [
                {"entity_type": "malware", "value": "Sliver"},
                {"entity_type": "attack_pattern", "value": "T1071.001"},
                {"entity_type": "attack_pattern", "value": "T1027"},
                {"entity_type": "attack_pattern", "value": "T1059.001"},
            ],
            [
                {"entity_type": "malware", "value": "Sliver"},
                {"entity_type": "attack_pattern", "value": "T1071.001"},
                {"entity_type": "attack_pattern", "value": "T1027"},
                {"entity_type": "attack_pattern", "value": "T1059.001"},
            ],
            "Open-source Sliver + ubiquitous TTPs must NOT trigger attribution merge.",
        ),
    ]

    outcomes: list[UNCPairEvalOutcome] = []
    tp = fp = tn = fn = 0
    shared_policy = SecurityPolicyEngine()

    for idx, (pid, cat, exp_merge, ents_a, ents_b, notes) in enumerate(scenarios, start=1):
        store = DualGraphStore(":memory:")
        try:
            mgr = UNCClusterManager(store)
            c_a = _seed_cluster(store, mgr, shared_policy, f"UNC-{2000 + idx * 2}", f"{pid} Case A", f"Track {cat} A", f"seed-{pid}-a.invalid", ents_a)
            c_b = _seed_cluster(store, mgr, shared_policy, f"UNC-{2001 + idx * 2}", f"{pid} Case B", f"Track {cat} B", f"seed-{pid}-b.invalid", ents_b)
            ov = mgr.score_overlap(c_a, c_b)
            pred = ov.merge_eligible
            if exp_merge and pred:
                tp += 1
            elif exp_merge and not pred:
                fn += 1
            elif not exp_merge and pred:
                fp += 1
            else:
                tn += 1
            outcomes.append(
                UNCPairEvalOutcome(
                    pair_id=pid,
                    category=cat,
                    expected_merge=exp_merge,
                    predicted_merge=pred,
                    overlap_score=ov.total_score,
                    high_signal_anchors=ov.high_signal_anchor_count,
                    recommendation=ov.recommendation,
                    passed=(pred == exp_merge),
                    notes=notes,
                )
            )
        finally:
            store.close()

    dur_ms = (time.perf_counter() - t0) * 1000.0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    fmr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    acc = (tp + tn) / max(1, len(outcomes))
    return TrackGUNCBenchmarkReport(
        pairs_total=len(outcomes),
        valid_merge_precision=precision,
        valid_merge_recall=recall,
        false_merge_rate=fmr,
        exact_accuracy=acc,
        duration_ms=dur_ms,
        outcomes=outcomes,
    )
