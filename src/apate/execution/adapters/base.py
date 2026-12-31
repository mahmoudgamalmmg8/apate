"""Backend Adapter Interface Contract (Section 11.6) & deterministic execution helpers."""

from __future__ import annotations

import abc
import copy
import time
from pathlib import Path
from typing import Any

from apate.evidence.cas import CASStore
from apate.execution.vm_provider import VMHandle, encode_ro_config_block
from apate.models.domain import (
    BackendCapability,
    ExecutionAttempt,
    ExecutionPlan,
    ExperimentScope,
    FirmwareProfile,
    Transformation,
    new_id,
)
from apate.models.enums import Milestone


class BackendAdapter(abc.ABC):
    """Uniform side-effect-isolated interface implemented by all APATE execution backends."""

    backend_id: str

    @abc.abstractmethod
    def get_capabilities(self) -> BackendCapability:
        """Return static capability descriptor for this backend."""

    def validate_plan(
        self,
        scope: ExperimentScope,
        profile: FirmwareProfile,
        plan: ExecutionPlan,
    ) -> dict[str, Any]:
        """Validate that the plan satisfies this backend's preconditions."""
        caps = self.get_capabilities()
        errors: list[str] = []

        target = next(
            (c for c in profile.components if c.component_id == scope.target_component_id), None
        )
        if target is None:
            errors.append(f"Target component {scope.target_component_id!r} not found in profile")
        else:
            isa_prefix = target.target_isa.split("_")[0]
            if (
                target.target_isa != "UNKNOWN"
                and target.target_isa not in caps.supported_targets
                and isa_prefix not in caps.supported_targets
            ):
                errors.append(
                    f"Target ISA {target.target_isa!r} unsupported by backend {caps.backend_id}"
                )

        if scope.research_objective.required_fidelity_floor > max(caps.execution_levels):
            errors.append(
                f"Objective fidelity floor {scope.research_objective.required_fidelity_floor} "
                f"exceeds backend max level {max(caps.execution_levels)}"
            )

        return {"valid": len(errors) == 0, "errors": errors}

    def prepare_input_blocks(
        self,
        plan: ExecutionPlan,
        cas: CASStore,
        runtime_dir: Path,
        iteration_idx: int = 0,
    ) -> tuple[list[Path], Path]:
        """Verify all NATIVE closure CAS blobs and encode deterministic RO config block."""
        ro_blobs: list[Path] = []
        for item in plan.scope.execution_closure:
            if item.blob_ref:
                ro_blobs.append(cas.get_verified_path(item.blob_ref))

        backend_cfg = self.compose_backend_config(plan)
        config_payload = {
            "plan_id": plan.plan_id,
            "iteration_idx": iteration_idx,
            "backend_id": self.backend_id,
            "rtc_seed_iso": plan.rtc_seed_iso,
            "rng_seed": plan.rng_seed,
            "target_component_id": plan.scope.target_component_id,
            "applied_transformations": [t.tx_id for t in plan.applied_transformations],
            "backend_config": backend_cfg,
        }
        ro_cfg_path = encode_ro_config_block(
            config_payload, runtime_dir / f"{plan.plan_id}-iter{iteration_idx}-ro-config.bin"
        )
        return ro_blobs, ro_cfg_path

    @abc.abstractmethod
    def compose_backend_config(self, plan: ExecutionPlan) -> dict[str, Any]:
        """Compile neutral ExecutionPlan + ordered Transformations into backend-native config."""

    def apply_delta(self, base_plan: ExecutionPlan, tx: Transformation) -> ExecutionPlan:
        """Return a new ExecutionPlan with strictly one Transformation appended (non-mutating)."""
        updated = copy.deepcopy(base_plan)
        updated.applied_transformations.append(copy.deepcopy(tx))
        return updated

    @abc.abstractmethod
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
        """Execute plan inside an isolated Tier S1 Execution VM (or deterministic harness)."""

    def teardown(self, handle: VMHandle | None) -> dict[str, Any]:
        if handle is None:
            return {"terminated": False, "note": "no active VM handle"}
        return {"vm_id": handle.vm_id, "terminated": True}


def evaluate_simulated_milestones(
    experiment_id: str,
    iteration_idx: int,
    plan: ExecutionPlan,
    backend_cfg: dict[str, Any],
    vm_profile: str,
    is_full_system: bool,
    simulated_faults: list[dict[str, Any]] | None = None,
) -> ExecutionAttempt:
    """Deterministic milestone evaluator for offline/CI execution verification.

    Evaluates overlays (NVRAM keys, pseudofiles, NIC bindings, init entrypoints) against
    known failure conditions so recovery, rollback, Tier 1 tracing, and Tier 3 probes can
    be rigorously tested end-to-end even when host QEMU worker QCOW2 images are not built yet.
    """
    t0 = time.monotonic()
    applied_tx_ids = {t.tx_id for t in plan.applied_transformations}
    nvram_map: dict[str, Any] = dict(backend_cfg.get("nvram", {}))
    pseudofiles: dict[str, Any] = dict(backend_cfg.get("pseudofiles", {}))
    net_cfg: dict[str, Any] = dict(backend_cfg.get("network", {}))
    faults = list(simulated_faults or [])

    milestones: list[Milestone] = [Milestone.M1_CPU_EXEC]
    telemetry: list[dict[str, Any]] = [
        {"ts": 0.01, "milestone": "M1_CPU_EXEC", "event": "cpu_init_ok", "backend": plan.selected_backend_id}
    ]
    exit_status = "SUCCESS"
    service_port_map: dict[str, Any] = {}

    if is_full_system:
        milestones.append(Milestone.M2_KERNEL_BOOT)
        telemetry.append(
            {
                "ts": 0.12,
                "milestone": "M2_KERNEL_BOOT",
                "event": "kernel_banner",
                "rtc_seed": plan.rtc_seed_iso,
                "rng_seed": plan.rng_seed,
            }
        )

    milestones.append(Milestone.M3_ROOTFS_MOUNT)
    telemetry.append({"ts": 0.25, "milestone": "M3_ROOTFS_MOUNT", "event": "rootfs_mounted_ro_cow"})

    # Check simulated or config-driven faults along ordered milestones
    for fault in faults:
        ftype = fault.get("type")
        if ftype == "missing_mtd" and "/dev/mtdblock0" not in pseudofiles and "tx.linux.dev.mtd_pseudofile" not in applied_tx_ids:
            telemetry.append(
                {
                    "ts": 0.30,
                    "milestone": "M3_ROOTFS_MOUNT",
                    "event": "error",
                    "message": "open('/dev/mtdblock0') failed: ENOENT",
                    "interface": "/dev/mtdblock0",
                }
            )
            exit_status = "FAILED_M3_ROOTFS_MOUNT"
            return _finish_attempt(
                experiment_id, iteration_idx, plan, vm_profile, milestones, exit_status,
                telemetry, service_port_map, t0,
            )

    milestones.append(Milestone.M4_INIT_RUNNING)
    telemetry.append({"ts": 0.45, "milestone": "M4_INIT_RUNNING", "event": "init_process_started"})

    for fault in faults:
        if fault.get("type") == "missing_nic" and not net_cfg.get("virtual_nics") and "tx.linux.net.synthesize_nic" not in applied_tx_ids:
            telemetry.append(
                {
                    "ts": 0.55,
                    "milestone": "M5_NETWORK_READY",
                    "event": "error",
                    "message": "SIOCSIFADDR failed: No such device br0",
                    "interface": "br0",
                }
            )
            exit_status = "FAILED_M5_NETWORK_READY"
            return _finish_attempt(
                experiment_id, iteration_idx, plan, vm_profile, milestones, exit_status,
                telemetry, service_port_map, t0,
            )

    milestones.append(Milestone.M5_NETWORK_READY)
    service_port_map = {
        "80/tcp": {
            "outer_vm_ip": "10.88.0.2",
            "outer_vm_port": 80,
            "inner_fw_ip": nvram_map.get("lan_ipaddr", "192.168.1.1"),
            "inner_fw_port": 80,
            "relay": "apate-in-vm-service-relay",
        }
    }
    telemetry.append(
        {
            "ts": 0.65,
            "milestone": "M5_NETWORK_READY",
            "event": "socket_listening",
            "service_port_map": service_port_map,
        }
    )

    for fault in faults:
        if fault.get("type") == "missing_nvram_key":
            key = fault.get("key", "lan_ipaddr")
            if key not in nvram_map and "tx.linux.nvram.defaults_overlay" not in applied_tx_ids:
                telemetry.append(
                    {
                        "ts": 0.78,
                        "milestone": "M6_TARGET_SERVICE_ALIVE",
                        "event": "nvram_miss",
                        "message": f"nvram_get('{key}') returned NULL; httpd exiting",
                        "nvram_key": key,
                    }
                )
                exit_status = "FAILED_M6_TARGET_SERVICE_ALIVE"
                return _finish_attempt(
                    experiment_id, iteration_idx, plan, vm_profile, milestones, exit_status,
                    telemetry, service_port_map, t0,
                )
        if fault.get("type") == "unresolvable_hardware_crypto":
            telemetry.append(
                {
                    "ts": 0.80,
                    "milestone": "M6_TARGET_SERVICE_ALIVE",
                    "event": "hardware_crypto_missing",
                    "message": "ioctl('/dev/otp_hsm') ENOTTY: physical eFUSE key required",
                    "interface": "/dev/otp_hsm",
                }
            )
            exit_status = "FAILED_UNRESOLVABLE_HARDWARE"
            return _finish_attempt(
                experiment_id, iteration_idx, plan, vm_profile, milestones, exit_status,
                telemetry, service_port_map, t0,
            )

    # Record Tier 1 interface interaction trace for all active overlays/mocks
    for k, v in sorted(nvram_map.items()):
        telemetry.append(
            {
                "ts": 0.90,
                "milestone": "M6_TARGET_SERVICE_ALIVE",
                "event": "tier1_interface_read",
                "interface": f"nvram:{k}",
                "materialization": "SYNTHESIZED",
                "value_redacted": "***" if "pass" in k.lower() else str(v),
            }
        )
    for pf in sorted(pseudofiles):
        telemetry.append(
            {
                "ts": 0.92,
                "milestone": "M6_TARGET_SERVICE_ALIVE",
                "event": "tier1_interface_read",
                "interface": pf,
                "materialization": "SYNTHESIZED",
            }
        )

    milestones.append(Milestone.M6_TARGET_SERVICE_ALIVE)
    telemetry.append(
        {
            "ts": 1.0,
            "milestone": "M6_TARGET_SERVICE_ALIVE",
            "event": "target_service_stable",
            "service": plan.scope.research_objective.target_service_hint or "httpd",
        }
    )

    return _finish_attempt(
        experiment_id, iteration_idx, plan, vm_profile, milestones, exit_status,
        telemetry, service_port_map, t0,
    )


def _finish_attempt(
    experiment_id: str,
    iteration_idx: int,
    plan: ExecutionPlan,
    vm_profile: str,
    milestones: list[Milestone],
    exit_status: str,
    telemetry: list[dict[str, Any]],
    service_port_map: dict[str, Any],
    t0: float,
) -> ExecutionAttempt:
    applied_tx = plan.applied_transformations[-1].tx_id if plan.applied_transformations else None
    return ExecutionAttempt(
        attempt_id=new_id("att"),
        experiment_id=experiment_id,
        iteration_idx=iteration_idx,
        plan_ref=plan.plan_id,
        vm_profile=vm_profile,
        isolation_tier_used=plan.isolation_tier,
        milestones_reached=milestones,
        exit_status=exit_status,
        applied_tx_id=applied_tx,
        peak_rss_mb=512.0,
        wall_time_sec=round(time.monotonic() - t0, 4),
        service_port_map=service_port_map,
        policy_stamps=["SIMULATED_EXECUTION_HARNESS"],
        telemetry_events=telemetry,
    )
