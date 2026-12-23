"""Kermion Applied ML Subsystem (Cascaded Prompt-Injection & AI-Misuse Defense)."""

from .classifier import (
    CascadeDecision,
    CascadedInjectionDetector,
    LogisticInjectionClassifier,
    normalize_and_deobfuscate,
)
from .clustering import (
    CAMPAIGN_CLUSTERING_BENCHMARK,
    CampaignArtifact,
    CampaignCluster,
    ClusteringMetrics,
    ClusteringResult,
    SemanticCampaignClusterer,
    evaluate_clustering_metrics,
    make_ollama_embedder,
    run_clustering_benchmark,
)
from .mitigation_compiler import (
    ClassifierSnapshotMetrics,
    ClosedLoopMitigationCompiler,
    MitigationBundle,
)

__all__ = [
    "CAMPAIGN_CLUSTERING_BENCHMARK",
    "CampaignArtifact",
    "CampaignCluster",
    "CascadeDecision",
    "CascadedInjectionDetector",
    "ClassifierSnapshotMetrics",
    "ClosedLoopMitigationCompiler",
    "ClusteringMetrics",
    "ClusteringResult",
    "LogisticInjectionClassifier",
    "MitigationBundle",
    "SemanticCampaignClusterer",
    "evaluate_clustering_metrics",
    "make_ollama_embedder",
    "normalize_and_deobfuscate",
    "run_clustering_benchmark",
]
