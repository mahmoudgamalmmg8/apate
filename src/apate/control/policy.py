"""Fail-closed Policy Engine enforcing isolation tiers, quotas, and capsule supremacy."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from apate.models.enums import AIMode, InputRisk, IsolationTier


class PolicyViolationError(PermissionError):
    """Raised when an operation violates a binding APATE security policy."""


@dataclass(frozen=True)
class WorkerQuota:
    profile_name: str
    ram_mb: int
    vcpus: int
    scratch_disk_gb: int
    wall_timeout_sec: int
    max_broker_bytes: int = 256 * 1024 * 1024
    max_metadata_bytes: int = 16 * 1024 * 1024


WORKER_QUOTAS: dict[str, WorkerQuota] = {
    "static-standard": WorkerQuota(
        profile_name="static-standard",
        ram_mb=4096,
        vcpus=2,
        scratch_disk_gb=12,
        wall_timeout_sec=300,
    ),
    "static-heavy": WorkerQuota(
        profile_name="static-heavy",
        ram_mb=8192,
        vcpus=4,
        scratch_disk_gb=16,
        wall_timeout_sec=900,
    ),
    "execution-standard": WorkerQuota(
        profile_name="execution-standard",
        ram_mb=6144,
        vcpus=2,
        scratch_disk_gb=16,
        wall_timeout_sec=900,
    ),
    "execution-heavy": WorkerQuota(
        profile_name="execution-heavy",
        ram_mb=10240,
        vcpus=4,
        scratch_disk_gb=24,
        wall_timeout_sec=1800,
    ),
}


@dataclass
class PolicyDecision:
    allowed: bool
    tier: IsolationTier
    stamps: list[str] = field(default_factory=list)
    reason: str = ""


class PolicyEngine:
    """Enforces Section 12.2 isolation policy, quotas, egress rules, and capsule supremacy."""

    def __init__(
        self,
        kvm_available: bool = True,
        allow_egress: bool = False,
        max_host_ram_allocation_mb: int = 10240,
    ) -> None:
        self.kvm_available = kvm_available
        self.allow_egress = allow_egress
        self.max_host_ram_allocation_mb = max_host_ram_allocation_mb

    def authorize_operation(
        self,
        operation: str,
        input_risk: InputRisk,
        requested_tier: IsolationTier | None = None,
    ) -> PolicyDecision:
        """Fail-closed authorization for static, capsule, and dynamic operations."""
        risk = InputRisk(input_risk)
        tier = IsolationTier(requested_tier) if requested_tier else IsolationTier.TIER_S1_KVM_VM

        if tier == IsolationTier.TIER_S3_PROHIBITED:
            raise PolicyViolationError("Tier S3 direct host execution is strictly prohibited")

        # Mandatory Tier S1 operations (zero casual override allowed for UNTRUSTED)
        if operation in {"untrusted_capsule_inspect", "dynamic_full_system", "dynamic_privileged"}:
            if tier != IsolationTier.TIER_S1_KVM_VM:
                raise PolicyViolationError(
                    f"Operation '{operation}' strictly requires TIER_S1_KVM_VM (got {tier.value})"
                )
            if not self.kvm_available:
                if operation == "untrusted_capsule_inspect" or risk == InputRisk.UNTRUSTED:
                    raise PolicyViolationError(
                        f"Operation '{operation}' blocked: /dev/kvm is unavailable on this host"
                    )
                return PolicyDecision(
                    allowed=True,
                    tier=IsolationTier.TIER_S1_KVM_VM,
                    stamps=["ISOLATION_DEGRADED"],
                    reason="Known-benign QEMU TCG execution without host /dev/kvm",
                )
            return PolicyDecision(allowed=True, tier=IsolationTier.TIER_S1_KVM_VM)

        if operation == "static_extraction":
            if risk == InputRisk.UNTRUSTED:
                if tier != IsolationTier.TIER_S1_KVM_VM:
                    raise PolicyViolationError(
                        "Untrusted firmware extraction is hard-blocked on Tier S2 containers; "
                        "TIER_S1_KVM_VM is mandatory"
                    )
                if not self.kvm_available:
                    raise PolicyViolationError(
                        "Untrusted firmware extraction blocked: /dev/kvm unavailable"
                    )
                return PolicyDecision(allowed=True, tier=IsolationTier.TIER_S1_KVM_VM)

            # KNOWN_BENIGN static analysis
            if tier == IsolationTier.TIER_S2_ROOTLESS_CONTAINER_BENIGN_ONLY:
                return PolicyDecision(
                    allowed=True,
                    tier=IsolationTier.TIER_S2_ROOTLESS_CONTAINER_BENIGN_ONLY,
                    stamps=["STATIC_SHARED_KERNEL_RISK"],
                    reason="User-declared KNOWN_BENIGN static scan on Tier S2",
                )
            if not self.kvm_available:
                return PolicyDecision(
                    allowed=True,
                    tier=IsolationTier.TIER_S2_ROOTLESS_CONTAINER_BENIGN_ONLY,
                    stamps=["STATIC_SHARED_KERNEL_RISK", "ISOLATION_DEGRADED"],
                    reason="Fallback to Tier S2 for KNOWN_BENIGN input without KVM",
                )
            return PolicyDecision(allowed=True, tier=IsolationTier.TIER_S1_KVM_VM)

        if operation == "dynamic_qemu_user":
            if risk == InputRisk.UNTRUSTED:
                if tier != IsolationTier.TIER_S1_KVM_VM or not self.kvm_available:
                    raise PolicyViolationError(
                        "Untrusted dynamic execution requires TIER_S1_KVM_VM with KVM"
                    )
                return PolicyDecision(allowed=True, tier=IsolationTier.TIER_S1_KVM_VM)
            if tier == IsolationTier.TIER_S2_ROOTLESS_CONTAINER_BENIGN_ONLY:
                return PolicyDecision(
                    allowed=True,
                    tier=IsolationTier.TIER_S2_ROOTLESS_CONTAINER_BENIGN_ONLY,
                    stamps=["ISOLATION_DEGRADED"],
                    reason="Known-benign Direct QEMU-user on Tier S2",
                )
            return PolicyDecision(allowed=True, tier=IsolationTier.TIER_S1_KVM_VM)

        raise PolicyViolationError(f"Unknown or unauthorized operation: {operation!r}")

    def validate_quota(self, profile_name: str) -> WorkerQuota:
        if profile_name not in WORKER_QUOTAS:
            raise PolicyViolationError(f"Unknown VM quota profile: {profile_name!r}")
        quota = WORKER_QUOTAS[profile_name]
        if quota.ram_mb > self.max_host_ram_allocation_mb:
            raise PolicyViolationError(
                f"Worker profile '{profile_name}' ({quota.ram_mb} MiB) exceeds host allocation cap "
                f"({self.max_host_ram_allocation_mb} MiB)"
            )
        return quota

    def enforce_capsule_supremacy(
        self, imported_capsule_policy: dict[str, Any]
    ) -> tuple[dict[str, Any], list[str]]:
        """Local host security policy unconditionally supersedes imported capsule flags."""
        overrides: list[str] = []
        effective = dict(imported_capsule_policy)

        if effective.get("allow_egress") and not self.allow_egress:
            effective["allow_egress"] = False
            overrides.append("OVERRIDDEN_CAPSULE_EGRESS_DENIED")

        if effective.get("isolation_tier") != IsolationTier.TIER_S1_KVM_VM.value:
            effective["isolation_tier"] = IsolationTier.TIER_S1_KVM_VM.value
            overrides.append("OVERRIDDEN_CAPSULE_FORCED_TIER_S1")

        if effective.get("auto_pull_remote_worker_image"):
            effective["auto_pull_remote_worker_image"] = False
            overrides.append("OVERRIDDEN_CAPSULE_REMOTE_IMAGE_BLOCKED")

        if effective.get("allow_host_loopback"):
            effective["allow_host_loopback"] = False
            overrides.append("OVERRIDDEN_CAPSULE_HOST_LOOPBACK_BLOCKED")

        return effective, overrides

    def authorize_ai(
        self, mode: AIMode, external_opt_in_confirmed: bool = False
    ) -> tuple[bool, list[str]]:
        ai_mode = AIMode(mode)
        if ai_mode == AIMode.OFF:
            return False, []
        if ai_mode == AIMode.LOCAL:
            return True, ["AI_ADVISORY_LOCAL"]
        if ai_mode == AIMode.EXTERNAL:
            if not external_opt_in_confirmed:
                raise PolicyViolationError(
                    "External AI mode requires explicit --confirm-external-ai opt-in"
                )
            return True, ["AI_ADVISORY_EXTERNAL"]
        raise PolicyViolationError(f"Unsupported AI mode: {mode}")
