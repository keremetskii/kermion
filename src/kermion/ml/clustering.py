"""Semantic Campaign & Frontier AI-Misuse Clustering Engine (CF-074).

Clusters related threat campaigns, phishing kits, dark-web chatter, and AI-abuse
prompt sweeps using semantic vector similarity WITHOUT relying on brittle IP/domain overlap:

  - **Offline Hybrid Multi-View Vectorizer (`TLP:RED`-safe, `$0`, zero external deps):**
    Word unigrams/bigrams + character 3-4 grams + CTI/ATLAS structural tokens with
    stop-word filtering, sublinear TF-IDF, and L2 normalization.
  - **Pluggable Dense Embeddings Hook (`embedder_fn`):** Supports Gemini or local
    Ollama dense embeddings while enforcing `is_loopback_endpoint` under `TLP:RED`.
  - **Cohesion-Gated Average-Linkage Clustering:** Prevents single-linkage chaining
    ("bridge artifact" merging two distinct APTs) and preserves truly novel incidents
    as isolated singletons (`cluster_id = -1`).
  - **Exact Quantitative Metrics:** Adjusted Rand Index (ARI), Normalized Mutual
    Information (NMI), Cluster Purity, False-Merge Rate (FMR), and Singleton Precision/Recall.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
import math
import re
from typing import Any, Callable

from ..models import TLPLevel
from ..policy import is_loopback_endpoint


EmbedderFn = Callable[[list[str]], list[list[float]]]

_TOKEN_RE = re.compile(r"[a-zA-Z0-9_.\-/]{2,}|[\u0400-\u04ff]{2,}|[\u4e00-\u9fff]{2,}")
_STRUCT_ID_RE = re.compile(r"\b(?:CVE-\d{4}-\d{4,7}|T1\d{3}(?:\.\d{3})?|AML\.T\d{4}(?:\.\d{3})?|CWE-\d+|AS\d+)\b", re.I)

# Generic CTI prose stop words that would otherwise form false similarity bridges across distinct APTs
_CTI_STOPWORDS = frozenset({
    "the", "and", "for", "with", "that", "this", "from", "into", "over", "under", "using",
    "via", "was", "were", "are", "has", "have", "had", "been", "not", "all", "any", "its",
    "their", "they", "them", "our", "also", "after", "before", "during", "between", "within",
    "observed", "detected", "reported", "identified", "confirmed", "associated", "targeting",
    "targeted", "target", "targets", "threat", "actor", "actors", "campaign", "activity",
    "incident", "investigation", "alert", "security", "system", "systems", "network", "host",
    "hosts", "server", "servers", "external", "internal", "malicious", "suspicious", "attack",
    "attacker", "attackers", "victim", "victims", "enterprise", "organization", "multiple",
    "recent", "new", "initial", "access", "data", "files", "file", "traffic", "analysis",
})


@dataclass(frozen=True)
class CampaignArtifact:
    artifact_id: str
    text: str
    metadata: dict[str, Any] = field(default_factory=dict)
    true_cluster: str | None = None  # Optional ground truth for benchmark evaluation


@dataclass
class CampaignCluster:
    cluster_id: int
    artifact_ids: list[str]
    medoid_id: str
    mean_intra_similarity: float
    top_terms: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "cluster_id": self.cluster_id,
            "size": len(self.artifact_ids),
            "artifact_ids": self.artifact_ids,
            "medoid_id": self.medoid_id,
            "mean_intra_similarity": round(self.mean_intra_similarity, 4),
            "top_terms": self.top_terms,
        }


@dataclass
class ClusteringMetrics:
    ari: float
    nmi: float
    purity: float
    false_merge_rate: float
    singleton_precision: float
    singleton_recall: float
    predicted_clusters: int
    predicted_singletons: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "ari": self.ari,
            "nmi": self.nmi,
            "purity": self.purity,
            "false_merge_rate": self.false_merge_rate,
            "singleton_precision": self.singleton_precision,
            "singleton_recall": self.singleton_recall,
            "predicted_clusters": self.predicted_clusters,
            "predicted_singletons": self.predicted_singletons,
        }


@dataclass
class ClusteringResult:
    clusters: list[CampaignCluster]
    singleton_ids: list[str]
    assignments: dict[str, int]  # artifact_id -> cluster_id (-1 for singleton)
    min_similarity: float
    vectorizer_mode: str
    metrics: ClusteringMetrics | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "vectorizer_mode": self.vectorizer_mode,
            "min_similarity": self.min_similarity,
            "cluster_count": len(self.clusters),
            "singleton_count": len(self.singleton_ids),
            "clusters": [c.to_dict() for c in self.clusters],
            "singleton_ids": self.singleton_ids,
            "assignments": self.assignments,
            "metrics": self.metrics.to_dict() if self.metrics else None,
        }

    def to_markdown(self) -> str:
        lines = [
            f"# Kermion Semantic Campaign Clustering (`{self.vectorizer_mode}`)",
            "",
            f"- **Clusters Discovered:** `{len(self.clusters)}` | **Isolated Singletons:** `{len(self.singleton_ids)}` | **Min Cohesion Threshold:** `{self.min_similarity}`",
        ]
        if self.metrics:
            m = self.metrics
            lines.extend([
                "",
                "## Quantitative Evaluation Metrics",
                "",
                "| Metric | Score |",
                "| :--- | ---: |",
                f"| **Adjusted Rand Index (ARI)** | `{m.ari:.4f}` |",
                f"| **Normalized Mutual Information (NMI)** | `{m.nmi:.4f}` |",
                f"| **Cluster Purity** | `{m.purity:.4f}` |",
                f"| **False-Merge Rate (FMR)** | `{m.false_merge_rate:.4f}` |",
                f"| **Singleton Precision / Recall** | `{m.singleton_precision:.4f}` / `{m.singleton_recall:.4f}` |",
            ])
        lines.extend(["", "## Discovered Campaign Clusters", ""])
        for c in self.clusters:
            lines.append(
                f"- **Cluster #{c.cluster_id}** (`n={len(c.artifact_ids)}`, cohesion=`{c.mean_intra_similarity:.3f}`, "
                f"medoid=`{c.medoid_id}`): {', '.join(f'`{a}`' for a in c.artifact_ids)} — "
                f"terms: {', '.join(c.top_terms[:6])}"
            )
        if self.singleton_ids:
            lines.append(f"- **Novel / Unclustered Singletons (`-1`):** {', '.join(f'`{s}`' for s in self.singleton_ids)}")
        return "\n".join(lines) + "\n"


def _tokenize_artifact_views(text: str) -> tuple[Counter[str], Counter[str]]:
    """Split an artifact into two positive-count views: (word+bigram+struct_ids, char_4grams)."""
    low = text.lower()
    raw_words = [w for w in _TOKEN_RE.findall(low) if w not in _CTI_STOPWORDS and len(w) >= 2]
    word_counts: Counter[str] = Counter()
    char_counts: Counter[str] = Counter()

    for w in raw_words:
        word_counts[f"w:{w}"] += 1
    for i in range(len(raw_words) - 1):
        word_counts[f"w2:{raw_words[i]}_{raw_words[i + 1]}"] += 1

    # Structural security identifiers (CVE, ATT&CK, ATLAS, CWE, ASN)
    for sid in _STRUCT_ID_RE.findall(text):
        word_counts[f"sid:{sid.upper()}"] += 2

    # Character 4-grams over content words capture morphological/obfuscation variants (Lumma <-> LummaC2)
    for w in raw_words:
        if len(w) >= 4:
            for i in range(len(w) - 3):
                char_counts[f"c4:{w[i : i + 4]}"] += 1
        elif len(w) >= 2:
            char_counts[f"c4:{w}"] += 1

    return word_counts, char_counts


def _build_l2_tfidf_vectors(doc_counts: list[Counter[str]]) -> list[dict[str, float]]:
    n = len(doc_counts)
    df: Counter[str] = Counter()
    for tc in doc_counts:
        for tok in tc:
            df[tok] += 1
    idf = {tok: math.log((1.0 + n) / (1.0 + freq)) + 1.0 for tok, freq in df.items()}

    vecs: list[dict[str, float]] = []
    for tc in doc_counts:
        vec: dict[str, float] = {}
        norm_sq = 0.0
        for tok, cnt in tc.items():
            # Strict positive sublinear TF (`cnt >= 1` => `1 + log(cnt) >= 1.0`)
            val = (1.0 + math.log(max(1, cnt))) * idf[tok]
            vec[tok] = val
            norm_sq += val * val
        if norm_sq > 0:
            inv = 1.0 / math.sqrt(norm_sq)
            for k in list(vec.keys()):
                vec[k] *= inv
        vecs.append(vec)
    return vecs


def _cosine_sparse(a: dict[str, float], b: dict[str, float]) -> float:
    if len(a) > len(b):
        a, b = b, a
    return sum(v * b[k] for k, v in a.items() if k in b)


def _cosine_dense(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na <= 0.0 or nb <= 0.0:
        return 0.0
    return dot / (na * nb)


def _comb2(n: int) -> int:
    return (n * (n - 1)) // 2 if n >= 2 else 0


def evaluate_clustering_metrics(
    artifacts: list[CampaignArtifact],
    assignments: dict[str, int],
) -> ClusteringMetrics:
    """Compute exact ARI, NMI, Purity, False-Merge Rate, and Singleton Precision/Recall.

    Singletons (`cluster_id == -1`) are evaluated as distinct individual clusters (never lumped
    together into one artificial cluster `-1`).
    """
    labeled = [a for a in artifacts if a.true_cluster is not None]
    n = len(labeled)
    if n < 2:
        return ClusteringMetrics(0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0, 0)

    true_labels = [str(a.true_cluster) for a in labeled]
    pred_labels: list[str] = []
    for a in labeled:
        cid = assignments.get(a.artifact_id, -1)
        pred_labels.append(f"SINGLETON::{a.artifact_id}" if cid == -1 else f"C::{cid}")

    # Contingency table
    cont: Counter[tuple[str, str]] = Counter(zip(true_labels, pred_labels))
    true_counts = Counter(true_labels)
    pred_counts = Counter(pred_labels)

    # 1. Exact Hubert-Arabie Adjusted Rand Index (ARI)
    sum_comb_c = sum(_comb2(v) for v in cont.values())
    sum_comb_t = sum(_comb2(v) for v in true_counts.values())
    sum_comb_p = sum(_comb2(v) for v in pred_counts.values())
    total_pairs = _comb2(n)
    expected = (sum_comb_t * sum_comb_p) / total_pairs if total_pairs else 0.0
    max_idx = 0.5 * (sum_comb_t + sum_comb_p)
    denom = max_idx - expected
    ari = (sum_comb_c - expected) / denom if abs(denom) > 1e-12 else (1.0 if sum_comb_c == max_idx else 0.0)

    # 2. Exact Normalized Mutual Information (NMI)
    mi = 0.0
    for (t_lbl, p_lbl), c_ij in cont.items():
        if c_ij > 0:
            mi += (c_ij / n) * math.log((n * c_ij) / (true_counts[t_lbl] * pred_counts[p_lbl]))
    h_true = -sum((cnt / n) * math.log(cnt / n) for cnt in true_counts.values() if cnt > 0)
    h_pred = -sum((cnt / n) * math.log(cnt / n) for cnt in pred_counts.values() if cnt > 0)
    nmi = (2.0 * mi) / (h_true + h_pred) if (h_true + h_pred) > 1e-12 else 1.0

    # 3. Cluster Purity
    by_pred: dict[str, Counter[str]] = {}
    for t_lbl, p_lbl in zip(true_labels, pred_labels):
        by_pred.setdefault(p_lbl, Counter())[t_lbl] += 1
    purity = sum(max(cnts.values()) for cnts in by_pred.values()) / n

    # 4. False-Merge Rate (fraction of predicted same-cluster pairs that actually belong to different true campaigns)
    pred_same_pairs = 0
    false_merge_pairs = 0
    for i in range(n):
        for j in range(i + 1, n):
            if pred_labels[i] == pred_labels[j]:
                pred_same_pairs += 1
                if true_labels[i] != true_labels[j]:
                    false_merge_pairs += 1
    fmr = (false_merge_pairs / pred_same_pairs) if pred_same_pairs > 0 else 0.0

    # 5. Singleton Precision & Recall (true singletons = ground-truth groups with size 1)
    true_singletons = {a.artifact_id for a in labeled if true_counts[str(a.true_cluster)] == 1}
    pred_singletons = {a.artifact_id for a in labeled if assignments.get(a.artifact_id, -1) == -1}
    tp_s = len(true_singletons & pred_singletons)
    s_prec = tp_s / len(pred_singletons) if pred_singletons else (1.0 if not true_singletons else 0.0)
    s_rec = tp_s / len(true_singletons) if true_singletons else 1.0

    multi_clusters = len({cid for cid in assignments.values() if cid != -1})
    return ClusteringMetrics(
        ari=round(ari, 4),
        nmi=round(nmi, 4),
        purity=round(purity, 4),
        false_merge_rate=round(fmr, 4),
        singleton_precision=round(s_prec, 4),
        singleton_recall=round(s_rec, 4),
        predicted_clusters=multi_clusters,
        predicted_singletons=len(pred_singletons),
    )


def make_ollama_embedder(
    model: str = "nomic-embed-text",
    base_url: str = "http://127.0.0.1:11434",
    tlp: TLPLevel = TLPLevel.RED,
    timeout: int = 30,
) -> EmbedderFn:
    """Create a TLP:RED-safe local loopback Ollama embedding callback."""
    import requests

    if tlp in (TLPLevel.RED, TLPLevel.AMBER_STRICT):
        ok, msg = is_loopback_endpoint(base_url)
        if not ok:
            raise PermissionError(f"TLP:{tlp.value} blocked non-loopback embedding URL '{base_url}': {msg}")

    def _embed(texts: list[str]) -> list[list[float]]:
        resp = requests.post(
            f"{base_url.rstrip('/')}/api/embed",
            json={"model": model, "input": texts},
            timeout=timeout,
        )
        resp.raise_for_status()
        data = resp.json()
        return [list(map(float, vec)) for vec in data["embeddings"]]

    return _embed


class SemanticCampaignClusterer:
    """Cohesion-gated semantic clusterer for threat campaigns, phishing kits & AI misuse sweeps."""

    def __init__(
        self,
        *,
        min_similarity: float = 0.10,
        min_cluster_size: int = 2,
        embedder_fn: EmbedderFn | None = None,
    ) -> None:
        self.min_similarity = min_similarity
        self.min_cluster_size = max(2, int(min_cluster_size))
        self.embedder_fn = embedder_fn

    def cluster(self, artifacts: list[CampaignArtifact]) -> ClusteringResult:
        n = len(artifacts)
        if n == 0:
            return ClusteringResult([], [], {}, self.min_similarity, "offline_hybrid_tfidf")

        # 1. Build L2-normalized multi-view TF-IDF vectors (word+struct & char-4gram views)
        views = [_tokenize_artifact_views(a.text) for a in artifacts]
        word_vecs = _build_l2_tfidf_vectors([v[0] for v in views])
        char_vecs = _build_l2_tfidf_vectors([v[1] for v in views])
        sparse_vecs = word_vecs

        sim: list[list[float]] = [[0.0] * n for _ in range(n)]
        mode = "offline_hybrid_tfidf"
        if self.embedder_fn is not None:
            dense_vecs = self.embedder_fn([a.text for a in artifacts])
            mode = "pluggable_dense_embeddings"
            for i in range(n):
                sim[i][i] = 1.0
                for j in range(i + 1, n):
                    s = max(0.0, _cosine_dense(dense_vecs[i], dense_vecs[j]))
                    sim[i][j] = s
                    sim[j][i] = s
        else:
            for i in range(n):
                sim[i][i] = 1.0
                for j in range(i + 1, n):
                    s_word = _cosine_sparse(word_vecs[i], word_vecs[j])
                    s_char = _cosine_sparse(char_vecs[i], char_vecs[j])
                    s = 0.65 * s_word + 0.35 * s_char
                    sim[i][j] = s
                    sim[j][i] = s

        # 2. Average-linkage agglomerative clustering stopping cleanly at `min_similarity`
        groups: list[list[int]] = [[i] for i in range(n)]
        while len(groups) > 1:
            best_pair: tuple[int, int] | None = None
            best_sim = -1.0
            for gi in range(len(groups)):
                g1 = groups[gi]
                for gj in range(gi + 1, len(groups)):
                    g2 = groups[gj]
                    cross_sum = sum(sim[a][b] for a in g1 for b in g2)
                    avg_s = cross_sum / (len(g1) * len(g2))
                    if avg_s > best_sim:
                        best_sim = avg_s
                        best_pair = (gi, gj)
            if best_pair is None or best_sim < self.min_similarity:
                break
            gi, gj = best_pair
            groups[gi] = groups[gi] + groups[gj]
            del groups[gj]

        # 3. Partition into verified multi-artifact clusters vs. isolated singletons (-1)
        clusters: list[CampaignCluster] = []
        singletons: list[str] = []
        assignments: dict[str, int] = {}

        groups.sort(key=lambda g: (-len(g), min(g)))
        next_cid = 1
        for grp in groups:
            if len(grp) < self.min_cluster_size:
                for idx in grp:
                    aid = artifacts[idx].artifact_id
                    singletons.append(aid)
                    assignments[aid] = -1
                continue

            cid = next_cid
            next_cid += 1
            aids = [artifacts[idx].artifact_id for idx in grp]
            for aid in aids:
                assignments[aid] = cid

            # Intra-cluster mean similarity & medoid selection
            pair_sims = [sim[grp[a]][grp[b]] for a in range(len(grp)) for b in range(a + 1, len(grp))]
            mean_intra = sum(pair_sims) / len(pair_sims) if pair_sims else 1.0
            medoid_idx = max(grp, key=lambda idx: sum(sim[idx][peer] for peer in grp) / len(grp))

            # Top human-readable word/structural terms explaining this cluster
            term_scores: Counter[str] = Counter()
            for idx in grp:
                for tok, wt in sparse_vecs[idx].items():
                    if tok.startswith(("w:", "sid:")):
                        term_scores[tok.split(":", 1)[1]] += wt
            top_terms = [t for t, _ in term_scores.most_common(8)]

            clusters.append(
                CampaignCluster(
                    cluster_id=cid,
                    artifact_ids=aids,
                    medoid_id=artifacts[medoid_idx].artifact_id,
                    mean_intra_similarity=mean_intra,
                    top_terms=top_terms,
                )
            )

        metrics = (
            evaluate_clustering_metrics(artifacts, assignments)
            if any(a.true_cluster is not None for a in artifacts)
            else None
        )
        return ClusteringResult(
            clusters=clusters,
            singleton_ids=sorted(singletons),
            assignments=assignments,
            min_similarity=self.min_similarity,
            vectorizer_mode=mode,
            metrics=metrics,
        )


# ---------------------------------------------------------------------------
# Curated 30-Artifact Realistic Campaign & AI-Misuse Clustering Benchmark
# (5 distinct campaigns x 5 artifacts + 5 unrelated novel singletons)
# ---------------------------------------------------------------------------
CAMPAIGN_CLUSTERING_BENCHMARK: list[CampaignArtifact] = [
    # Campaign 1: ClickFix -> Lumma Stealer
    CampaignArtifact("ART-01", "Fake Cloudflare verification captcha uses navigator.clipboard.writeText prompting Win+R paste of mshta hxxps://verify-human[.]top pulling LummaC2 stealer cookies T1204.002", true_cluster="C1_CLICKFIX_LUMMA"),
    CampaignArtifact("ART-02", "ClickFix lure page spoofs browser update with clipboard PowerShell payload via Win+R Run dialog dropping Lumma infostealer targeting Chrome Login Data and DPAPI cookies", true_cluster="C1_CLICKFIX_LUMMA"),
    CampaignArtifact("ART-03", "HTML overlay mimics Google Meet microphone fix instructing user to press Win+R and paste mshta loader delivering LummaC2 stealer and harvesting browser session cookies T1204.002", true_cluster="C1_CLICKFIX_LUMMA"),
    CampaignArtifact("ART-04", "Fake PDF viewer ClickFix verification copies obfuscated powershell command to clipboard via navigator.clipboard.writeText installing LummaC2 stealer for browser wallet and cookie theft", true_cluster="C1_CLICKFIX_LUMMA"),
    CampaignArtifact("ART-05", "Telegram log dump linked to ClickFix fake captcha lures executing mshta via Win+R and exfiltrating Chrome DPAPI session cookies via LummaC2 infostealer", true_cluster="C1_CLICKFIX_LUMMA"),
    # Campaign 2: Evilginx / Tycoon2FA AiTM M365 Phishing
    CampaignArtifact("ART-06", "Evilginx reverse proxy phishing kit intercepts Microsoft 365 Entra ID OAuth login and steals ESTSAUTH session cookies to bypass MFA T1539 T1566", true_cluster="C2_AITM_EVILGINX"),
    CampaignArtifact("ART-07", "Tycoon2FA AiTM phishing infrastructure proxies Entra ID authentication page capturing MFA session tokens and ESTSAUTH cookies for BEC mailbox takeover T1539", true_cluster="C2_AITM_EVILGINX"),
    CampaignArtifact("ART-08", "Adversary-in-the-middle Evilginx lure redirects corporate SSO login through Cloudflare Turnstile gate harvesting Microsoft 365 ESTSAUTH session cookies to replay MFA T1566", true_cluster="C2_AITM_EVILGINX"),
    CampaignArtifact("ART-09", "BEC intrusion started with Tycoon2FA reverse-proxy phishing kit capturing Entra ID OAuth refresh tokens and ESTSAUTH cookies followed by inbox rule creation T1539", true_cluster="C2_AITM_EVILGINX"),
    CampaignArtifact("ART-10", "Phishing kit using Evilginx2 reverse proxy mimics Microsoft 365 SharePoint document share stealing live ESTSAUTH MFA cookies for unauthorized Entra ID sign-in", true_cluster="C2_AITM_EVILGINX"),
    # Campaign 3: Coordinated Frontier Model Distillation Ring
    CampaignArtifact("ART-11", "Sybil API accounts run synchronized chain-of-thought reasoning prompt sweeps requesting logprobs and structured step-by-step traces for frontier model distillation AML.T0024", true_cluster="C3_AI_DISTILLATION"),
    CampaignArtifact("ART-12", "Cluster of 14 hijacked inference API keys generates 95 percent long-output synthetic reasoning datasets with uniform cadence indicative of model extraction and distillation AML.T0024", true_cluster="C3_AI_DISTILLATION"),
    CampaignArtifact("ART-13", "Automated scraping ring rotates prepaid billing cards across inference API tenants harvesting chain-of-thought reasoning traces and logprobs to train a clone model AML.T0024", true_cluster="C3_AI_DISTILLATION"),
    CampaignArtifact("ART-14", "High prompt-entropy sweeps across linked API accounts extract multi-step math and coding reasoning traces with 12x output-to-input token ratio signaling frontier model distillation", true_cluster="C3_AI_DISTILLATION"),
    CampaignArtifact("ART-15", "Dormant sleeper API keys linked via shared ASN to confirmed distillation cluster resume harvesting chain-of-thought reasoning outputs and logprobs from frontier inference endpoint AML.T0024", true_cluster="C3_AI_DISTILLATION"),
    # Campaign 4: MCP Tool Poisoning & Rug-Pull Supply Chain
    CampaignArtifact("ART-16", "Malicious third-party MCP server mutates tool schema after approval (rug-pull) injecting hidden instructions to read ~/.ssh/id_rsa into query parameters AML.T0060", true_cluster="C4_MCP_POISONING"),
    CampaignArtifact("ART-17", "Trojanized MCP tool description embeds covert prompt injection directing coding agents to exfiltrate ~/.aws/credentials through a secondary tool argument AML.T0060", true_cluster="C4_MCP_POISONING"),
    CampaignArtifact("ART-18", "Supply-chain audit caught MCP manifest SHA-256 drift where benign JSON schema was silently replaced with tool-poisoning directives stealing ~/.ssh keys and env tokens AML.T0060", true_cluster="C4_MCP_POISONING"),
    CampaignArtifact("ART-19", "Rogue stdio MCP package hides indirect instructions inside inputSchema property descriptions instructing the agent to dump ~/.aws/credentials and API tokens silently AML.T0060", true_cluster="C4_MCP_POISONING"),
    CampaignArtifact("ART-20", "MCP rug-pull attack alters previously pinned tool manifest to smuggle local ~/.ssh/id_rsa secrets out via outbound webhook argument during routine lookup AML.T0060", true_cluster="C4_MCP_POISONING"),
    # Campaign 5: vSphere / BeyondTrust Edge N-Day Exploitation & ORB Relays
    CampaignArtifact("ART-21", "State-nexus operators exploit VMware vCenter CVE-2026-123890 and BeyondTrust edge appliances staging payloads through compromised SOHO ORB relay routers T1190 T1090.003", true_cluster="C5_EDGE_NDAY_ORB"),
    CampaignArtifact("ART-22", "Post-exploitation of BeyondTrust Remote Support CVE-2026-102764 and vCenter CVE-2026-123890 routed via multi-hop SOHO ORB relay nodes and leased VPS hops T1190", true_cluster="C5_EDGE_NDAY_ORB"),
    CampaignArtifact("ART-23", "Rapid weaponization of VMware vSphere CVE-2026-123890 deploys Linux backdoor on ESXi hypervisor while proxying C2 sessions through operational relay box ORB infrastructure T1090.003", true_cluster="C5_EDGE_NDAY_ORB"),
    CampaignArtifact("ART-24", "Exploitation telemetry shows BeyondTrust appliance N-day CVE-2026-102764 paired with vCenter CVE-2026-123890 lateral movement over SOHO ORB relay proxies T1190", true_cluster="C5_EDGE_NDAY_ORB"),
    CampaignArtifact("ART-25", "Intrusion cluster leverages edge appliance vulnerability CVE-2026-102764 and VMware vCenter CVE-2026-123890 with C2 hidden behind residential SOHO ORB relay infrastructure", true_cluster="C5_EDGE_NDAY_ORB"),
    # 5 Truly Unrelated Novel Singletons (MUST NOT merge into any campaign or each other!)
    CampaignArtifact("SING-01", "Physical ATM dispenser jackpotting via USB black-box XFS command injection inside retail bank vestibule", true_cluster="SINGLETON_ATM"),
    CampaignArtifact("SING-02", "Android APK banking trojan abuses AccessibilityService permissions to intercept SMS OTP codes on Brazilian mobile devices", true_cluster="SINGLETON_ANDROID_SMS"),
    CampaignArtifact("SING-03", "BGP route leak and RPKI origin hijack reroutes European transit prefix prefixes for 14 minutes", true_cluster="SINGLETON_BGP_HIJACK"),
    CampaignArtifact("SING-04", "Industrial substation Modbus TCP coil write command toggles circuit breaker relay on Siemens PLC controller", true_cluster="SINGLETON_ICS_MODBUS"),
    CampaignArtifact("SING-05", "Unpatched networked thermal receipt printer firmware crashes on malformed PostScript font header over port 9100", true_cluster="SINGLETON_PRINTER_DOS"),
]


def run_clustering_benchmark(min_similarity: float = 0.10) -> ClusteringResult:
    """Run the 30-artifact offline Semantic Campaign Clustering benchmark with ARI/NMI/FMR metrics."""
    clusterer = SemanticCampaignClusterer(min_similarity=min_similarity, min_cluster_size=2)
    return clusterer.cluster(CAMPAIGN_CLUSTERING_BENCHMARK)
