"""DuckDB Large-Scale SQL Hunting Execution Engine, Quantitative Evaluator & Dual-Graph Bridge."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import time
from typing import Any

from ..admiralty import lookup_source_reliability
from ..models import EntityType, EvidenceReceipt, ExplorationNodeType, NodeStatus, RelationshipType, TLPLevel, utcnow_iso
from ..storage import DualGraphStore
from .queries import BUILTIN_AI_HUNTS, RECURSIVE_SLEEPER_PIVOT_SQL, SQLHuntSpec
from .schema import _require_duckdb


@dataclass
class HuntEvaluationMetrics:
    true_positives: int
    false_positives: int
    false_negatives: int
    hard_negative_fps: int
    precision: float
    recall: float
    f1: float
    fpr_on_benign_accounts: float


@dataclass
class HuntExecutionResult:
    hunt: SQLHuntSpec
    matched_rows: list[dict[str, Any]]
    flagged_accounts: list[str]
    latency_ms: float
    rows_per_second: float
    eval_metrics: HuntEvaluationMetrics | None = None


@dataclass
class SleeperPivotFinding:
    account_id: str
    min_hop: int
    discovery_reason: str
    shared_artifact: str


@dataclass
class TelemetryHuntSuiteReport:
    source_path: str
    total_rows_scanned: int
    unique_accounts_scanned: int
    total_query_latency_ms: float
    aggregate_rows_per_second: float
    results: list[HuntExecutionResult]
    sleeper_pivots: list[SleeperPivotFinding] = field(default_factory=list)
    timestamp_utc: str = field(default_factory=utcnow_iso)

    @property
    def overall_precision(self) -> float | None:
        evals = [r.eval_metrics for r in self.results if r.eval_metrics is not None]
        if not evals:
            return None
        tp = sum(e.true_positives for e in evals)
        fp = sum(e.false_positives for e in evals)
        return round(tp / (tp + fp), 4) if (tp + fp) else 1.0

    @property
    def overall_recall(self) -> float | None:
        evals = [r.eval_metrics for r in self.results if r.eval_metrics is not None]
        if not evals:
            return None
        tp = sum(e.true_positives for e in evals)
        fn = sum(e.false_negatives for e in evals)
        return round(tp / (tp + fn), 4) if (tp + fn) else 1.0

    @property
    def overall_f1(self) -> float | None:
        p = self.overall_precision
        r = self.overall_recall
        if p is None or r is None:
            return None
        return round((2 * p * r) / (p + r), 4) if (p + r) else 0.0

    @property
    def total_hard_negative_fps(self) -> int:
        return sum(r.eval_metrics.hard_negative_fps for r in self.results if r.eval_metrics is not None)


class DuckDBTelemetryHunter:
    """Executes ANSI SQL threat hunts directly over Parquet / CSV / JSONL telemetry via DuckDB."""

    def __init__(self, hunts: tuple[SQLHuntSpec, ...] | list[SQLHuntSpec] = BUILTIN_AI_HUNTS) -> None:
        self.hunts = list(hunts)

    def run_parquet_suite(
        self,
        parquet_path: str | Path,
        run_recursive_pivot: bool = True,
    ) -> TelemetryHuntSuiteReport:
        duckdb = _require_duckdb()
        path_str = str(Path(parquet_path).resolve()).replace("'", "''")

        con = duckdb.connect(":memory:")
        try:
            # Mount Parquet as zero-copy view (DuckDB pushes projections & predicates straight into Parquet row groups!)
            con.execute(f"CREATE VIEW ai_api_logs AS SELECT * FROM read_parquet('{path_str}');")

            meta_row = con.execute(
                "SELECT COUNT(*) AS total_rows, COUNT(DISTINCT account_id) AS unique_accts FROM ai_api_logs"
            ).fetchone()
            total_rows = int(meta_row[0]) if meta_row else 0
            unique_accounts = int(meta_row[1]) if meta_row else 0

            # Detect if benchmark ground_truth_label column is present for honest Precision/Recall/F1 scoring
            cols = {str(r[0]).lower() for r in con.execute("DESCRIBE ai_api_logs").fetchall()}
            has_gt = "ground_truth_label" in cols

            gt_by_label: dict[str, set[str]] = {}
            benign_accounts: set[str] = set()
            hard_negative_accounts: set[str] = set()
            if has_gt:
                for lbl, acct in con.execute(
                    "SELECT DISTINCT ground_truth_label, account_id FROM ai_api_logs"
                ).fetchall():
                    lbl_s, acct_s = str(lbl), str(acct)
                    gt_by_label.setdefault(lbl_s, set()).add(acct_s)
                    if lbl_s.startswith("benign"):
                        benign_accounts.add(acct_s)
                    if lbl_s.startswith("benign_hard_negative"):
                        hard_negative_accounts.add(acct_s)

            results: list[HuntExecutionResult] = []
            total_ms = 0.0
            all_flagged_seeds: list[str] = []

            for spec in self.hunts:
                t0 = time.perf_counter()
                cur = con.execute(spec.duckdb_sql)
                col_names = [d[0] for d in cur.description]
                raw_rows = cur.fetchall()
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                total_ms += elapsed_ms

                dict_rows = [{k: _serialize_cell(v) for k, v in zip(col_names, row)} for row in raw_rows]
                flagged = [str(r["account_id"]) for r in dict_rows if "account_id" in r]
                all_flagged_seeds.extend(flagged)

                metrics: HuntEvaluationMetrics | None = None
                if has_gt and spec.target_ground_truth_label:
                    expected = gt_by_label.get(spec.target_ground_truth_label, set())
                    pred_set = set(flagged)
                    tp = len(pred_set & expected)
                    fp = len(pred_set - expected)
                    fn = len(expected - pred_set)
                    hn_fps = len(pred_set & hard_negative_accounts)
                    prec = round(tp / (tp + fp), 4) if (tp + fp) else 1.0
                    rec = round(tp / (tp + fn), 4) if (tp + fn) else 1.0
                    f1 = round((2 * prec * rec) / (prec + rec), 4) if (prec + rec) else 0.0
                    benign_fp = len(pred_set & benign_accounts)
                    fpr = round(benign_fp / len(benign_accounts), 6) if benign_accounts else 0.0
                    metrics = HuntEvaluationMetrics(
                        true_positives=tp,
                        false_positives=fp,
                        false_negatives=fn,
                        hard_negative_fps=hn_fps,
                        precision=prec,
                        recall=rec,
                        f1=f1,
                        fpr_on_benign_accounts=fpr,
                    )

                rps = round(total_rows / max(elapsed_ms / 1000.0, 0.0001), 0)
                results.append(
                    HuntExecutionResult(
                        hunt=spec,
                        matched_rows=dict_rows,
                        flagged_accounts=flagged,
                        latency_ms=elapsed_ms,
                        rows_per_second=rps,
                        eval_metrics=metrics,
                    )
                )

            sleeper_pivots: list[SleeperPivotFinding] = []
            if run_recursive_pivot and all_flagged_seeds:
                # Only pass distillation/cyberops seeds (high-confidence shared infrastructure clusters)
                cluster_seeds = sorted(
                    {
                        acct
                        for res in results
                        if res.hunt.hunt_id in ("HUNT-AI-001", "HUNT-AI-003")
                        for acct in res.flagged_accounts
                    }
                )
                if cluster_seeds:
                    p_rows = con.execute(
                        RECURSIVE_SLEEPER_PIVOT_SQL,
                        {"seed_accounts": cluster_seeds},
                    ).fetchall()
                    for r in p_rows:
                        sleeper_pivots.append(
                            SleeperPivotFinding(
                                account_id=str(r[0]),
                                min_hop=int(r[1]),
                                discovery_reason=str(r[2]),
                                shared_artifact=str(r[3]),
                            )
                        )
        finally:
            con.close()

        agg_rps = round((total_rows * max(1, len(results))) / max(total_ms / 1000.0, 0.0001), 0)
        return TelemetryHuntSuiteReport(
            source_path=str(parquet_path),
            total_rows_scanned=total_rows,
            unique_accounts_scanned=unique_accounts,
            total_query_latency_ms=round(total_ms, 2),
            aggregate_rows_per_second=agg_rps,
            results=results,
            sleeper_pivots=sleeper_pivots,
        )


def _serialize_cell(val: Any) -> Any:
    if hasattr(val, "isoformat"):
        return val.isoformat()
    return val


def ingest_hunt_findings_to_dual_graph(
    store: DualGraphStore,
    investigation_id: str,
    report: TelemetryHuntSuiteReport,
    tlp: TLPLevel = TLPLevel.AMBER,
) -> dict[str, int]:
    """Bridge DuckDB SQL hunting hits into Kermion's Dual-Graph with SHA-256 Evidence Receipts."""
    receipts_minted = 0
    entities_linked = 0
    facts_added = 0

    for res in report.results:
        if not res.matched_rows:
            continue
        receipt = EvidenceReceipt.mint(
            investigation_id=investigation_id,
            source_name="duckdb_sql_hunter",
            source_reliability=lookup_source_reliability("duckdb_sql_hunter"),
            query_ref=f"{res.hunt.hunt_id}:{report.source_path}",
            raw_payload={
                "hunt_id": res.hunt.hunt_id,
                "mitre_atlas_id": res.hunt.mitre_atlas_id,
                "total_rows_scanned": report.total_rows_scanned,
                "latency_ms": res.latency_ms,
                "matched_count": len(res.matched_rows),
                "sample_rows": res.matched_rows[:15],
            },
            tlp_level=tlp,
            root_origin_id=f"duckdb:{res.hunt.hunt_id}",
        )
        store.save_receipt(receipt)
        receipts_minted += 1

        fact_text = (
            f"DuckDB SQL hunt {res.hunt.hunt_id} ({res.hunt.name}, {res.hunt.mitre_atlas_id}) scanned "
            f"{report.total_rows_scanned:,} AI API log rows in {res.latency_ms:.1f} ms and flagged "
            f"{len(res.flagged_accounts)} account(s): {', '.join(res.flagged_accounts[:6])}."
        )
        fact_node = store.add_exploration_node(
            investigation_id=investigation_id,
            node_type=ExplorationNodeType.FACT,
            title=f"SQL Hunt Hit: {res.hunt.hunt_id}",
            status=NodeStatus.COMPLETED,
            content={"facts": [fact_text], "hunt_id": res.hunt.hunt_id, "flagged_accounts": res.flagged_accounts},
            admiralty_grade="A2",
            evidence_receipt_id=receipt.id,
        )
        facts_added += 1

        cluster_name = f"{res.hunt.hunt_id}:{res.hunt.name}"
        cluster_ent = store.upsert_entity(
            EntityType.INTRUSION_SET,
            cluster_name,
            tlp_level=tlp,
            attributes={
                "mitre_atlas_id": res.hunt.mitre_atlas_id,
                "severity": res.hunt.severity,
                "flagged_account_count": len(res.flagged_accounts),
                "latency_ms": res.latency_ms,
            },
        )
        store.anchor_entity(investigation_id, fact_node.id, cluster_ent.id, hop_depth=1)
        entities_linked += 1

        # Link MITRE ATLAS / ATT&CK technique to the discovered cluster
        for tid in [t.strip() for t in res.hunt.mitre_atlas_id.split("/") if t.strip()]:
            t_ent = store.upsert_entity(EntityType.ATTACK_PATTERN, tid, tlp_level=tlp)
            store.anchor_entity(investigation_id, fact_node.id, t_ent.id, hop_depth=1)
            store.add_relationship(
                cluster_ent.id,
                t_ent.id,
                RelationshipType.USES_TECHNIQUE,
                evidence_receipt_id=receipt.id,
                admiralty_grade="A2",
            )
            entities_linked += 1

    return {
        "receipts_minted": receipts_minted,
        "entities_linked": entities_linked,
        "facts_added": facts_added,
    }


def render_hunt_scorecard_markdown(report: TelemetryHuntSuiteReport) -> str:
    """Render a concise quantitative Markdown benchmark report for SQL hunting."""
    lines = [
        "# Kermion Large-Scale SQL Threat Hunting Scorecard (DuckDB + Parquet)",
        "",
        f"**Timestamp (UTC):** `{report.timestamp_utc}`  ",
        f"**Telemetry Source:** `{Path(report.source_path).name}`  ",
        f"**Scale:** `{report.total_rows_scanned:,}` API log rows across `{report.unique_accounts_scanned:,}` unique accounts  ",
        f"**Total Query Time (4 Hunts):** `{report.total_query_latency_ms:.1f} ms` "
        f"(effective scan rate: `{report.aggregate_rows_per_second:,.0f} rows/sec`)",
        "",
        "## Per-Hunt Detection & Performance Results",
        "",
        "| Hunt ID | Threat Scenario | MITRE ATLAS | Flagged Accts | Latency (ms) | Precision | Recall | F1 | Hard-Neg FPs |",
        "| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in report.results:
        if r.eval_metrics:
            m = r.eval_metrics
            p_s, r_s, f1_s, hn_s = f"`{m.precision:.3f}`", f"`{m.recall:.3f}`", f"`{m.f1:.3f}`", f"`{m.hard_negative_fps}`"
        else:
            p_s = r_s = f1_s = hn_s = "—"
        lines.append(
            f"| `{r.hunt.hunt_id}` | {r.hunt.name} | `{r.hunt.mitre_atlas_id}` | "
            f"`{len(r.flagged_accounts)}` | `{r.latency_ms:.1f}` | {p_s} | {r_s} | {f1_s} | {hn_s} |"
        )

    if report.overall_f1 is not None:
        lines.extend(
            [
                "",
                "## Aggregate Benchmark Summary",
                "",
                f"* **Overall Account Precision:** `{report.overall_precision:.4f}`",
                f"* **Overall Account Recall:** `{report.overall_recall:.4f}`",
                f"* **Overall F1:** `{report.overall_f1:.4f}`",
                f"* **Hard-Negative False Positives (CI bots, internal safety eval, heavy SaaS):** `{report.total_hard_negative_fps}`",
            ]
        )

    if report.sleeper_pivots:
        lines.extend(
            [
                "",
                "## Recursive 2-Hop Sleeper Account Discovery (`WITH RECURSIVE`)",
                "",
                "| Discovered Sleeper Account | Hop | Link Reason | Shared Artifact |",
                "| :--- | ---: | :--- | :--- |",
            ]
        )
        for sp in report.sleeper_pivots:
            lines.append(
                f"| `{sp.account_id}` | `{sp.min_hop}` | `{sp.discovery_reason}` | `{sp.shared_artifact}` |"
            )

    lines.extend(
        [
            "",
            "> **Note on Honest Evaluation:** Synthetic Parquet benchmarks verify SQL correctness, "
            "hard-negative resistance, and columnar execution speed at 1M+ rows. Real production LLM "
            "telemetry has noisier proxy churn and partial TLS fingerprints, requiring continuous threshold "
            "re-calibration against live abuse labels.",
            "",
        ]
    )
    return "\n".join(lines)
