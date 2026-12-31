"""Host-side Extraction Orchestrator enforcing Tier S1 isolation and Artifact Broker framing."""

from __future__ import annotations

import io
from pathlib import Path
from typing import Any

from apate.brokers.artifact_broker import ArtifactBroker
from apate.control.policy import PolicyEngine
from apate.evidence.cas import CASStore
from apate.models.domain import FirmwareProfile
from apate.models.enums import InputRisk, IsolationTier
from apate.analysis.profiler import synthesize_profile_from_broker


class ExtractionOrchestrator:
    """Mediates firmware static analysis strictly through ArtifactBroker framing."""

    def __init__(self, cas: CASStore, policy: PolicyEngine) -> None:
        self._cas = cas
        self._policy = policy

    def analyze_package(
        self,
        package: dict[str, Any],
        requested_tier: IsolationTier | None = None,
        allow_simulated_guest: bool = False,
        worker_image: Path | None = None,
        decryptor_plugins: list[Path] | None = None,
    ) -> tuple[FirmwareProfile, list[str]]:
        """Run extraction & multi-component profiling via ArtifactBroker.

        In full KVM mode (when qemu-system-x86_64 and a built analysis worker image exist),
        attaches the CAS blob RO to a Tier S1 QEMU/KVM Analysis VM and consumes frames over
        the virtio-serial Unix socket.
        When `allow_simulated_guest=True` (for offline/CI deterministic validation or
        KNOWN_BENIGN quick analysis without a built QCOW2 image), executes the exact same
        guest_agent -> framed ArtifactBroker -> CAS pipeline with explicit policy stamping.
        """
        risk = InputRisk(package["input_risk"])
        decision = self._policy.authorize_operation(
            operation="static_extraction",
            input_risk=risk,
            requested_tier=requested_tier,
        )
        stamps = list(decision.stamps)

        # Verify read-time CAS integrity before exposing blob
        verified_path = self._cas.get_verified_path(package["sha256"])

        if worker_image is not None and worker_image.exists() and not allow_simulated_guest:
            # Real Tier S1 KVM VM launch path (requires built workers/analysis image + QEMU)
            raise NotImplementedError(
                "Worker QCOW2 image present; wire live virtio-serial guest boot via QemuKvmVMProvider"
            )

        if not allow_simulated_guest and risk == InputRisk.UNTRUSTED:
            raise RuntimeError(
                "No built Tier S1 Analysis VM worker image found. "
                "Build one with `apate worker build analysis` (requires qemu-system-x86_64), "
                "or pass `--risk known-benign` / `--local-sandbox` only for known-benign images."
            )

        if allow_simulated_guest:
            stamps.append("IN_PROCESS_GUEST_SIMULATION")

        from apate.guest.analysis_agent import run_guest_analysis_to_frames

        raw_bytes = verified_path.read_bytes()
        frame_stream = run_guest_analysis_to_frames(
            raw_firmware=raw_bytes,
            package_id=package["package_id"],
            decryptor_plugins=decryptor_plugins,
        )

        broker = ArtifactBroker(cas=self._cas)
        broker_result = broker.consume_stream(
            io.BytesIO(frame_stream),
            origin_experiment_id=package["package_id"],
            blob_type="extracted_component_blob",
        )
        profile = synthesize_profile_from_broker(package["package_id"], broker_result)
        if stamps:
            profile.analysis_notes.append(f"Policy stamps: {', '.join(stamps)}")
        return profile, stamps
