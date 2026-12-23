"""Tests for CF-074 Semantic Campaign & Frontier AI-Misuse Clustering + ARI/NMI/FMR Metrics."""

from __future__ import annotations

from click.testing import CliRunner
import pytest

from kermion.cli import main as cli_main
from kermion.mcp_server import KermionMCPServer
from kermion.ml.clustering import (
    CampaignArtifact,
    SemanticCampaignClusterer,
    make_ollama_embedder,
    run_clustering_benchmark,
)
from kermion.models import TLPLevel
from kermion.storage import DualGraphStore


def test_semantic_campaign_clustering_benchmark_high_ari_zero_false_merges() -> None:
    res = run_clustering_benchmark(min_similarity=0.10)
    assert res.metrics is not None
    m = res.metrics
    assert m.ari >= 0.90, f"Expected high ARI >= 0.90, got {m}"
    assert m.nmi >= 0.92, f"Expected high NMI >= 0.92, got {m}"
    assert m.purity >= 0.95, f"Expected high purity >= 0.95, got {m}"
    assert m.false_merge_rate == 0.0, f"Zero false merges across distinct campaigns expected, got {m}"
    assert m.singleton_recall >= 0.80, f"Novel singletons must not be force-merged: {m}"
    assert len(res.clusters) == 5


def test_semantic_clustering_pluggable_dense_embedder_and_tlp_red_loopback_guard() -> None:
    # Pluggable dense embeddings callback works seamlessly
    def _fake_embedder(texts: list[str]) -> list[list[float]]:
        out = []
        for t in texts:
            if "lumma" in t.lower():
                out.append([1.0, 0.0, 0.0])
            elif "evilginx" in t.lower():
                out.append([0.0, 1.0, 0.0])
            else:
                out.append([0.0, 0.0, 1.0])
        return out

    arts = [
        CampaignArtifact("a1", "Lumma sample 1", true_cluster="lumma"),
        CampaignArtifact("a2", "Lumma sample 2", true_cluster="lumma"),
        CampaignArtifact("b1", "Evilginx sample 1", true_cluster="evilginx"),
        CampaignArtifact("b2", "Evilginx sample 2", true_cluster="evilginx"),
        CampaignArtifact("s1", "Unrelated ICS Modbus", true_cluster="solo"),
    ]
    res = SemanticCampaignClusterer(min_similarity=0.8, embedder_fn=_fake_embedder).cluster(arts)
    assert res.vectorizer_mode == "pluggable_dense_embeddings"
    assert res.metrics is not None and res.metrics.ari == 1.0
    assert res.singleton_ids == ["s1"]

    # TLP:RED blocks non-loopback Ollama embedding URL!
    with pytest.raises(PermissionError, match="non-loopback"):
        make_ollama_embedder(base_url="http://10.0.0.55:11434", tlp=TLPLevel.RED)


def test_cluster_campaigns_cli_and_mcp_tool() -> None:
    runner = CliRunner()
    r = runner.invoke(cli_main, ["cluster-campaigns", "--benchmark"])
    assert r.exit_code == 0, r.output
    assert "Adjusted Rand Index (ARI)" in r.output

    store = DualGraphStore(":memory:")
    try:
        srv = KermionMCPServer(store=store)
        resp = srv.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 20,
                "method": "tools/call",
                "params": {
                    "name": "cluster_campaigns",
                    "arguments": {
                        "artifacts": [
                            {"artifact_id": "x1", "text": "ClickFix fake captcha navigator.clipboard mshta LummaC2 stealer"},
                            {"artifact_id": "x2", "text": "ClickFix clipboard lure Win+R mshta LummaC2 browser cookies"},
                            {"artifact_id": "x3", "text": "BGP RPKI transit route leak Europe prefix"},
                        ]
                    },
                },
            }
        )
        sc = resp["result"]["structuredContent"]
        assert sc["cluster_count"] == 1
        assert sc["singleton_ids"] == ["x3"]
    finally:
        store.close()
