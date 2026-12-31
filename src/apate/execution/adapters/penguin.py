"""Phase 6 Primary Level 4 Full-System Adapter: PENGUIN (MIT LL, NDSS BAR 2025)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from apate.evidence.cas import CASStore
from apate.execution.adapters.base import BackendAdapter, evaluate_simulated_milestones
from apate.models.domain import BackendCapability, ExecutionAttempt, ExecutionPlan
from apate.models.enums import IsolationTier


class PenguinAdapter(BackendAdapter):
    """Declarative full-system rehosting adapter generating PENGUIN YAML configurations."""

    backend_id = "penguin"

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
            execution_levels=[4],
            supports_vendor_ko=False,
            privilege_model="internal_vm_tun",
            required_isolation_tier=IsolationTier.TIER_S1_KVM_VM,
            instrumentation_tiers=["T1_INTERACTION", "T3_DIFFERENTIAL_SENSITIVITY"],
            supported_pseudofiles=["/proc/*", "/dev/*", "/sys/*", "ioctl_models"],
            snapshot_support=True,
            observability_score=9,
            overlay_score=10,
            known_limitations=[
                "Substituted generic kernel (does not load vendor binary .ko modules)",
                "Run-to-run non-determinism measured across k-trial stability checks",
            ],
        )

    def compose_backend_config(self, plan: ExecutionPlan) -> dict[str, Any]:
        """Emit declarative PENGUIN YAML-compatible config dictionary."""
        penguin_cfg: dict[str, Any] = {
            "core": {
                "target": plan.scope.target_component_id,
                "rtc_seed": plan.rtc_seed_iso,
                "rng_seed": plan.rng_seed,
                "penguin_vpn": True,
                "root_shell": True,
            },
            "plugins": {
                "netbinds": {"enabled": True},
                "nvram_trace": {"enabled": True},
                "pseudofiles_trace": {"enabled": True},
            },
            "nvram": dict(plan.base_config.get("nvram", {})),
            "pseudofiles": dict(plan.base_config.get("pseudofiles", {})),
            "network": dict(plan.base_config.get("network", {"penguin_vpn": True})),
            "static_files": dict(plan.base_config.get("static_files", {})),
            "env": dict(plan.base_config.get("env", {})),
        }
        for tx in plan.applied_transformations:
            delta = tx.overlay_delta
            for key in ("nvram", "pseudofiles", "network", "static_files", "env"):
                if key in delta and isinstance(delta[key], dict):
                    penguin_cfg[key].update(delta[key])
        return penguin_cfg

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
                "PenguinAdapter requires a locally built PENGUIN worker VM "
                "(`apate worker build penguin`) and `qemu-system-x86_64`, "
                "or pass `--simulate` for dry-run validation."
            )
        return evaluate_simulated_milestones(
            experiment_id=experiment_id,
            iteration_idx=iteration_idx,
            plan=plan,
            backend_cfg=backend_cfg,
            vm_profile="execution-standard",
            is_full_system=True,
            simulated_faults=simulated_faults,
        )
