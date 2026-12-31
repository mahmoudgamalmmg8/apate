"""Phase 6 Primary Level 2-3 User-Space Adapter: FIRMENSTEIN + GuestWeave (Apache-2.0)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from apate.evidence.cas import CASStore
from apate.execution.adapters.base import BackendAdapter, evaluate_simulated_milestones
from apate.models.domain import BackendCapability, ExecutionAttempt, ExecutionPlan
from apate.models.enums import IsolationTier


class FirmensteinAdapter(BackendAdapter):
    """API-centric user-space service rehosting adapter (Apache-2.0, USENIX Security 2026)."""

    backend_id = "firmenstein"

    def get_capabilities(self) -> BackendCapability:
        return BackendCapability(
            backend_id=self.backend_id,
            version="1.0.0",
            supported_domains=["embedded_linux"],
            supported_targets=[
                "mips",
                "mips32le",
                "mips32be",
                "mips32le_o32",
                "mips32be_o32",
                "arm",
                "armle",
                "armle_sf",
                "armle_hf",
                "aarch64",
                "aarch64_le",
                "x86",
                "x86_64",
            ],
            execution_levels=[2, 3],
            supports_vendor_ko=False,
            privilege_model="internal_vm_chroot_qemu_user",
            required_isolation_tier=IsolationTier.TIER_S1_KVM_VM,
            instrumentation_tiers=["T1_INTERACTION", "T3_DIFFERENTIAL_SENSITIVITY"],
            supported_pseudofiles=["api_interventions", "nvram_hooks", "socket_bind_hooks"],
            snapshot_support=True,
            observability_score=8,
            overlay_score=9,
            known_limitations=[
                "User-space emulation only (no Linux kernel, iptables/firewall, or driver fidelity)",
            ],
        )

    def compose_backend_config(self, plan: ExecutionPlan) -> dict[str, Any]:
        cfg: dict[str, Any] = {
            "engine": "firmenstein-guestweave",
            "target_component": plan.scope.target_component_id,
            "target_service": plan.scope.research_objective.target_service_hint or "httpd",
            "api_interventions": list(plan.base_config.get("api_interventions", [])),
            "nvram": dict(plan.base_config.get("nvram", {})),
            "pseudofiles": dict(plan.base_config.get("pseudofiles", {})),
            "network": dict(plan.base_config.get("network", {"bind_hook": True})),
            "env": dict(plan.base_config.get("env", {})),
        }
        for tx in plan.applied_transformations:
            delta = tx.overlay_delta
            if "nvram" in delta:
                cfg["nvram"].update(delta["nvram"])
            if "pseudofiles" in delta:
                cfg["pseudofiles"].update(delta["pseudofiles"])
            if "network" in delta:
                cfg["network"].update(delta["network"])
            if "api_interventions" in delta:
                cfg["api_interventions"].extend(delta["api_interventions"])
        return cfg

    def execute(
        self,
        experiment_id: str,
        iteration_idx: int,
        plan: ExecutionPlan,
        cas: CASStore,
        runtime_dir: Path,
        timeout_sec: int = 900,
        allow_simulated_execution: bool = False,
        simulated_faults: list[dict[str, Any]] | None = None,
    ) -> ExecutionAttempt:
        self.prepare_input_blocks(plan, cas, runtime_dir, iteration_idx=iteration_idx)
        backend_cfg = self.compose_backend_config(plan)
        if not allow_simulated_execution:
            raise RuntimeError(
                "FirmensteinAdapter requires a locally built user-space worker VM "
                "(`apate worker build userspace`) and `qemu-system-x86_64`, "
                "or pass `--simulate` for dry-run validation."
            )
        return evaluate_simulated_milestones(
            experiment_id=experiment_id,
            iteration_idx=iteration_idx,
            plan=plan,
            backend_cfg=backend_cfg,
            vm_profile="execution-standard",
            is_full_system=False,
            simulated_faults=simulated_faults,
        )
