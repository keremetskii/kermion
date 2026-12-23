"""Base connector contract enforcing TLP/PAP gates, rate pacing, and SHA-256 receipts."""

from __future__ import annotations

from abc import ABC, abstractmethod
import time

from ..admiralty import lookup_source_reliability
from ..models import ConnectorResult, EntityType, EvidenceReceipt, PAPMode, TLPLevel
from ..policy import SecurityPolicyEngine


class BaseConnector(ABC):
    name: str = "base"
    supported_entity_types: tuple[EntityType, ...] = ()
    is_external: bool = True
    is_active: bool = False  # Passive-First by default!
    min_interval_seconds: float = 0.0

    def __init__(self) -> None:
        self._last_call_ts: float = 0.0

    def supports(self, entity_type: EntityType) -> bool:
        return entity_type in self.supported_entity_types

    def _pace(self) -> None:
        if self.min_interval_seconds <= 0:
            return
        elapsed = time.monotonic() - self._last_call_ts
        if elapsed < self.min_interval_seconds:
            time.sleep(self.min_interval_seconds - elapsed)
        self._last_call_ts = time.monotonic()

    def execute_guarded(
        self,
        investigation_id: str,
        entity_type: EntityType,
        value: str,
        tlp: TLPLevel,
        pap: PAPMode,
        policy: SecurityPolicyEngine,
        hitl_approval_token: str | None = None,
    ) -> tuple[ConnectorResult | None, EvidenceReceipt | None, str]:
        """Run policy check -> rate pace -> connector query -> mint SHA-256 EvidenceReceipt."""
        decision = policy.check_connector_call(
            tlp=tlp,
            pap=pap,
            source_name=self.name,
            is_external=self.is_external,
            is_active=self.is_active,
            hitl_approval_token=hitl_approval_token,
        )
        if not decision.allowed:
            return None, None, decision.reason

        self._pace()
        result = self.fetch(entity_type, value)
        receipt = EvidenceReceipt.mint(
            investigation_id=investigation_id,
            source_name=result.source_name,
            source_reliability=lookup_source_reliability(result.source_name),
            query_ref=result.query_ref,
            raw_payload=result.raw_payload,
            tlp_level=tlp,
            root_origin_id=result.root_origin_id,
            tainted_untrusted=result.tainted_untrusted,
            prompt_injection_hit=result.prompt_injection_hit,
        )
        return result, receipt, "ok"

    @abstractmethod
    def fetch(self, entity_type: EntityType, value: str) -> ConnectorResult:
        """Perform the actual lookup and return deterministic extracted entities/relations."""
