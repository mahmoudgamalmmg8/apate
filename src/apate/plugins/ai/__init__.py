"""Optional AI advisory plugin (Phase 11)."""

from apate.plugins.ai.advisor import (
    MAX_EVIDENCE_PACKET_BYTES,
    AIAdvisoryError,
    OptionalAIAdvisor,
    build_redacted_evidence_packet,
    parse_and_validate_proposal,
)

__all__ = [
    "AIAdvisoryError",
    "MAX_EVIDENCE_PACKET_BYTES",
    "OptionalAIAdvisor",
    "build_redacted_evidence_packet",
    "parse_and_validate_proposal",
]
