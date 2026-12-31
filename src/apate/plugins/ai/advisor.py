"""Optional AI Advisory Plugin (Phase 11 — Strictly Post-Core & OFF by Default).

Security & Epistemic Invariants (Section 17):
- Disabled by default (--ai-mode=off). Deleting this module breaks zero Phase 1-10 tests.
- Receives ONLY bounded, redacted JSON EvidencePacket (<= 32 KiB) — zero raw firmware access.
- Zero host/shell command execution; cannot alter sandbox or network policy.
- Emits schema-validated AIProposal objects permanently tagged source='ai_proposal',
  evidence_status='HEURISTIC' until independently verified by deterministic runtime probes.
"""

from __future__ import annotations

import json
from typing import Any

import httpx

from apate.capsules.manager import redact_value
from apate.control.policy import PolicyEngine
from apate.models.domain import AIProposal, new_id
from apate.models.enums import AIMode, EvidenceStatus, RedactionProfile

MAX_EVIDENCE_PACKET_BYTES = 32 * 1024


class AIAdvisoryError(RuntimeError):
    """Raised when an AI evidence packet or proposal violates safety/schema bounds."""


def build_redacted_evidence_packet(
    profile_summary: dict[str, Any],
    failed_attempt: dict[str, Any],
    available_tx_ids: list[str],
) -> dict[str, Any]:
    """Build a strictly redacted JSON EvidencePacket capped at <= 32 KiB (no raw firmware)."""
    raw_packet = {
        "target_components": [
            {
                "component_id": c.get("component_id"),
                "role": c.get("role"),
                "target_isa": c.get("target_isa"),
                "filesystem_type": c.get("filesystem_type"),
            }
            for c in profile_summary.get("components", [])
        ],
        "attempt_exit_status": failed_attempt.get("exit_status"),
        "milestones_reached": failed_attempt.get("milestones_reached", []),
        "telemetry_tail": failed_attempt.get("telemetry_events", [])[-20:],
        "available_transformations": sorted(available_tx_ids),
    }
    redacted, redaction_count = redact_value(raw_packet, RedactionProfile.STRICT_PUBLIC)
    redacted["redaction_count"] = redaction_count

    encoded = json.dumps(redacted, sort_keys=True).encode("utf-8")
    if len(encoded) > MAX_EVIDENCE_PACKET_BYTES:
        # Trim telemetry tail deterministically to stay under 32 KiB
        redacted["telemetry_tail"] = redacted["telemetry_tail"][-5:]
        encoded = json.dumps(redacted, sort_keys=True).encode("utf-8")
        if len(encoded) > MAX_EVIDENCE_PACKET_BYTES:
            raise AIAdvisoryError(
                f"EvidencePacket ({len(encoded)} bytes) exceeds 32 KiB safety bound"
            )
    return redacted


def parse_and_validate_proposal(
    raw_response: dict[str, Any],
    allowed_tx_ids: set[str],
) -> AIProposal:
    """Validate advisory JSON response and enforce source='ai_proposal' + HEURISTIC status."""
    candidate_tx = raw_response.get("candidate_tx_id")
    if candidate_tx is not None and candidate_tx not in allowed_tx_ids:
        raise AIAdvisoryError(
            f"AI proposed unknown/unauthorized transformation: {candidate_tx!r}"
        )

    overlay = raw_response.get("overlay_delta", {})
    if not isinstance(overlay, dict):
        raise AIAdvisoryError("AIProposal overlay_delta must be a JSON object")

    # Never allow AI proposals to inject shell commands or policy overrides
    forbidden_keys = {"shell_command", "exec", "allow_egress", "isolation_tier", "sudo"}
    if forbidden_keys.intersection(overlay.keys()):
        raise AIAdvisoryError("AIProposal attempted forbidden command or policy mutation")

    return AIProposal(
        proposal_id=new_id("aiprop"),
        candidate_tx_id=candidate_tx,
        overlay_delta=overlay,
        rationale=str(raw_response.get("rationale", "Advisory suggestion")),
        source="ai_proposal",
        evidence_status=EvidenceStatus.HEURISTIC,
        verified_by_probe=False,
    )


class OptionalAIAdvisor:
    """Opt-in advisory client supporting local OpenAI-compatible servers or external opt-in."""

    def __init__(
        self,
        policy: PolicyEngine,
        mode: AIMode = AIMode.OFF,
        endpoint_url: str = "http://127.0.0.1:11434/v1/chat/completions",
        model_name: str = "local-model",
        api_key: str | None = None,
        external_opt_in_confirmed: bool = False,
    ) -> None:
        self._policy = policy
        self.mode = AIMode(mode)
        self.endpoint_url = endpoint_url
        self.model_name = model_name
        self._api_key = api_key
        self._external_opt_in = external_opt_in_confirmed

    def propose_recovery(
        self,
        evidence_packet: dict[str, Any],
        allowed_tx_ids: set[str],
    ) -> AIProposal | None:
        enabled, _stamps = self._policy.authorize_ai(self.mode, self._external_opt_in)
        if not enabled:
            return None

        packet_bytes = json.dumps(evidence_packet, sort_keys=True).encode("utf-8")
        if len(packet_bytes) > MAX_EVIDENCE_PACKET_BYTES:
            raise AIAdvisoryError("EvidencePacket exceeds 32 KiB bound")

        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"

        payload = {
            "model": self.model_name,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "Return JSON only with keys: candidate_tx_id, overlay_delta, rationale. "
                        "Select only from available_transformations."
                    ),
                },
                {"role": "user", "content": packet_bytes.decode("utf-8")},
            ],
            "temperature": 0.0,
        }
        resp = httpx.post(self.endpoint_url, headers=headers, json=payload, timeout=30.0)
        resp.raise_for_status()
        content = resp.json()["choices"][0]["message"]["content"]
        parsed = json.loads(content)
        return parse_and_validate_proposal(parsed, allowed_tx_ids)
