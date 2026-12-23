"""Modular Defensive Domain Pack SDK (CF-060).

Enables Kermion to scale from CTI-first into a full Defensive Security OS covering
DFIR/IR, SOC Triage, Counter-AI Defense, Cloud/Identity CDR, VM/AppSec, Purple Team & GRC
via cleanly pluggable, community-validatable Domain Packs.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..frameworks import AnalysisFrameworkSpec
from ..playbooks import PlaybookSpec
from ..reporting.profiles import StyleProfile


@dataclass
class DefensiveDomainPack:
    pack_id: str
    name: str
    discipline: str  # CTI | Counter-AI | DFIR | SOC | Cloud-ITDR | VM-AppSec | Purple | GRC
    version: str
    description: str
    author: str = "Kermion Community"
    frameworks: list[AnalysisFrameworkSpec] = field(default_factory=list)
    playbooks: list[PlaybookSpec] = field(default_factory=list)
    report_profiles: list[StyleProfile] = field(default_factory=list)
    sigma_rules: dict[str, str] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)


class PackRegistry:
    """Central registry loading and mounting Defensive Domain Packs onto Kermion."""

    def __init__(self) -> None:
        self._packs: dict[str, DefensiveDomainPack] = {}

    def register(self, pack: DefensiveDomainPack) -> None:
        self._packs[pack.pack_id] = pack

    def get(self, pack_id: str) -> DefensiveDomainPack:
        if pack_id not in self._packs:
            raise KeyError(f"Domain Pack '{pack_id}' is not registered.")
        return self._packs[pack_id]

    def list_packs(self) -> list[DefensiveDomainPack]:
        return list(self._packs.values())
