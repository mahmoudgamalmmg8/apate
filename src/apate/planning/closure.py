"""Execution Dependency Closure builder & objective presets (Phase 7)."""

from __future__ import annotations

from typing import Any

from apate.models.domain import (
    ClosureItem,
    ExperimentScope,
    ResearchObjective,
    UnmodeledDependency,
    new_id,
)
from apate.models.enums import (
    ClosureMaterialization,
    ComponentRole,
    ObjectiveCategory,
    UnmodeledStatus,
)

OBJECTIVE_PRESETS: dict[ObjectiveCategory, dict[str, Any]] = {
    ObjectiveCategory.WEB_AUTH: {
        "required_fidelity_floor": 3,
        "essential_subsystems": ["userspace_http_service", "network_stack", "config_nvram"],
        "probe_suite_refs": ["probes/web_auth_default.yaml"],
        "target_service_hint": "httpd",
        "forbidden_transformations": ["tx.linux.auth.disable_check"],
    },
    ObjectiveCategory.NETWORK_SERVICE: {
        "required_fidelity_floor": 2,
        "essential_subsystems": ["target_network_daemon", "network_stack"],
        "probe_suite_refs": ["probes/network_service_default.yaml"],
        "target_service_hint": "service",
        "forbidden_transformations": [],
    },
    ObjectiveCategory.CONFIG_HANDLING: {
        "required_fidelity_floor": 3,
        "essential_subsystems": ["config_parser", "config_nvram"],
        "probe_suite_refs": ["probes/web_auth_default.yaml"],
        "target_service_hint": "httpd",
        "forbidden_transformations": [],
    },
    ObjectiveCategory.PRIV_ESC: {
        "required_fidelity_floor": 4,
        "essential_subsystems": ["linux_kernel", "userspace_permissions", "init_tree"],
        "probe_suite_refs": [],
        "target_service_hint": "init",
        "forbidden_transformations": ["tx.linux.auth.disable_check"],
    },
    ObjectiveCategory.KERNEL_MODULE: {
        "required_fidelity_floor": 5,
        "essential_subsystems": ["vendor_kernel_modules", "linux_kernel"],
        "probe_suite_refs": [],
        "target_service_hint": None,
        "forbidden_transformations": [],
    },
    ObjectiveCategory.PERIPHERAL_DRIVER: {
        "required_fidelity_floor": 5,
        "essential_subsystems": ["physical_peripheral_silicon", "vendor_kernel_modules"],
        "probe_suite_refs": [],
        "target_service_hint": None,
        "forbidden_transformations": [],
    },
    ObjectiveCategory.STATIC_AUDIT: {
        "required_fidelity_floor": 1,
        "essential_subsystems": ["static_profile"],
        "probe_suite_refs": [],
        "target_service_hint": None,
        "forbidden_transformations": [],
    },
}


def build_research_objective(
    category: ObjectiveCategory | str,
    target_service_hint: str | None = None,
) -> ResearchObjective:
    cat = ObjectiveCategory(category)
    preset = OBJECTIVE_PRESETS[cat]
    return ResearchObjective(
        objective_id=new_id("obj"),
        category=cat,
        required_fidelity_floor=preset["required_fidelity_floor"],
        essential_subsystems=list(preset["essential_subsystems"]),
        probe_suite_refs=list(preset["probe_suite_refs"]),
        target_service_hint=target_service_hint or preset["target_service_hint"],
        forbidden_transformations=list(preset["forbidden_transformations"]),
    )


def build_experiment_scope(
    profile: dict[str, Any],
    objective: ResearchObjective,
    target_component_id: str | None = None,
) -> ExperimentScope:
    """Materialize strictly ONE primary target component + Execution Dependency Closure."""
    components = profile.get("components", [])
    if not components:
        raise ValueError("Cannot build ExperimentScope from empty FirmwareProfile")

    # Select single primary target component
    target: dict[str, Any] | None = None
    if target_component_id:
        target = next((c for c in components if c["component_id"] == target_component_id), None)
        if target is None:
            raise KeyError(f"Requested target component {target_component_id!r} not in profile")
    else:
        preferred_roles = [ComponentRole.LINUX_USERSPACE.value, ComponentRole.SERVICE_BINARY.value]
        for role in preferred_roles:
            target = next((c for c in components if c["role"] == role), None)
            if target:
                break
        if target is None:
            target = components[0]

    closure: list[ClosureItem] = [
        ClosureItem(
            component_id=target["component_id"],
            role=ComponentRole(target["role"]),
            materialization=ClosureMaterialization.NATIVE,
            blob_ref=target.get("extracted_blob_ref"),
            note="Primary target component",
        )
    ]
    unmodeled: list[UnmodeledDependency] = []
    static_only: list[str] = []

    needs_kernel = objective.category in {
        ObjectiveCategory.WEB_AUTH,
        ObjectiveCategory.CONFIG_HANDLING,
        ObjectiveCategory.PRIV_ESC,
        ObjectiveCategory.KERNEL_MODULE,
        ObjectiveCategory.PERIPHERAL_DRIVER,
    }
    if needs_kernel:
        closure.append(
            ClosureItem(
                component_id="comp-kernel-generic",
                role=ComponentRole.OS_KERNEL,
                materialization=ClosureMaterialization.SUBSTITUTED,
                note="Substituted generic rehosting Linux kernel",
            )
        )

    nvram_keys = target.get("metadata", {}).get("nvram_keys", [])
    if nvram_keys or objective.category in {
        ObjectiveCategory.WEB_AUTH,
        ObjectiveCategory.CONFIG_HANDLING,
    }:
        closure.append(
            ClosureItem(
                component_id="comp-nvram-overlay",
                role=ComponentRole.CONFIG_STORE,
                materialization=ClosureMaterialization.SYNTHESIZED,
                source_tx="tx.linux.nvram.defaults_overlay",
                note=f"Reversible NVRAM KV overlay ({len(nvram_keys)} static keys detected)",
            )
        )

    for comp in components:
        cid = comp["component_id"]
        if cid == target["component_id"]:
            continue
        role = ComponentRole(comp["role"])
        if role in {ComponentRole.WIRELESS_RADIO_FW, ComponentRole.AUXILIARY_MCU_FW}:
            essential = objective.category == ObjectiveCategory.PERIPHERAL_DRIVER
            unmodeled.append(
                UnmodeledDependency(
                    component_id=cid,
                    role=role,
                    unmodeled_status=UnmodeledStatus.STUBBED,
                    essential=essential,
                    impact=(
                        "Essential peripheral silicon unavailable in software"
                        if essential
                        else f"Non-essential for {objective.category.value}"
                    ),
                )
            )
        elif role == ComponentRole.BOOTLOADER:
            static_only.append(cid)
        elif role == ComponentRole.OS_KERNEL:
            static_only.append(cid)
        elif role == ComponentRole.CONFIG_STORE:
            closure.append(
                ClosureItem(
                    component_id=cid,
                    role=role,
                    materialization=ClosureMaterialization.NATIVE,
                    blob_ref=comp.get("extracted_blob_ref"),
                    note="Native extracted config store",
                )
            )
        else:
            static_only.append(cid)

    return ExperimentScope(
        scope_id=new_id("scope"),
        research_objective=objective,
        target_component_id=target["component_id"],
        execution_closure=closure,
        unmodeled_dependencies=unmodeled,
        static_only_components=static_only,
        rationale=(
            f"Scoped to primary target {target['component_id']} ({target['role']}) "
            f"for objective {objective.category.value}"
        ),
    )
