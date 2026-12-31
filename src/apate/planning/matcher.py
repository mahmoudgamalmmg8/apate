"""Capability Registry, Two-Stage Hard/Soft Backend Matcher, and Configuration Composer."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from apate.control.policy import PolicyEngine, PolicyViolationError
from apate.models.domain import (
    BackendCapability,
    ExecutionPlan,
    ExperimentScope,
    new_id,
)
from apate.models.enums import InputRisk, IsolationTier, ObjectiveCategory

DEFAULT_KB_ROOT = Path(__file__).resolve().parents[3] / "kb" / "general"


def load_backend_registry(kb_root: Path | None = None) -> list[BackendCapability]:
    root = kb_root or DEFAULT_KB_ROOT
    yaml_path = root / "backends" / "backends.yaml"
    raw = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
    return [
        BackendCapability(
            backend_id=item["backend_id"],
            version=item["version"],
            supported_domains=list(item["supported_domains"]),
            supported_targets=list(item["supported_targets"]),
            execution_levels=list(item["execution_levels"]),
            supports_vendor_ko=bool(item["supports_vendor_ko"]),
            privilege_model=item["privilege_model"],
            required_isolation_tier=IsolationTier(item["required_isolation_tier"]),
            instrumentation_tiers=list(item["instrumentation_tiers"]),
            supported_pseudofiles=list(item.get("supported_pseudofiles", [])),
            snapshot_support=bool(item.get("snapshot_support", False)),
            observability_score=int(item.get("observability_score", 5)),
            overlay_score=int(item.get("overlay_score", 5)),
            known_limitations=list(item.get("known_limitations", [])),
        )
        for item in raw.get("backends", [])
    ]


class CapabilityMatcher:
    """Two-stage matcher: Hard Constraint Elimination -> Objective-Weighted Soft Ranking.

    Invariant: Hard constraints can NEVER be overridden by soft scores.
    """

    def __init__(
        self,
        backends: list[BackendCapability],
        policy: PolicyEngine,
    ) -> None:
        self._backends = backends
        self._policy = policy

    def match_and_plan(
        self,
        package: dict[str, Any],
        profile: dict[str, Any],
        scope: ExperimentScope,
    ) -> ExecutionPlan:
        objective = scope.research_objective
        components = profile.get("components", [])
        target = next(
            (c for c in components if c["component_id"] == scope.target_component_id), None
        )
        target_isa = target["target_isa"] if target else "UNKNOWN"
        isa_prefix = target_isa.split("_")[0]

        eligible: list[dict[str, Any]] = []
        eliminated: list[dict[str, Any]] = []

        # Static audit needs no dynamic backend
        if objective.category == ObjectiveCategory.STATIC_AUDIT:
            return ExecutionPlan(
                plan_id=new_id("plan"),
                package_id=package["package_id"],
                scope=scope,
                selected_backend_id=None,
                eligible_backends=[],
                eliminated_backends=[{"backend_id": "*", "reasons": ["STATIC_AUDIT_ONLY"]}],
                base_config={"mode": "static_audit"},
            )

        for cap in self._backends:
            reasons: list[str] = []

            # Hard Constraint 1: Vendor .ko support for KERNEL_MODULE
            if objective.category == ObjectiveCategory.KERNEL_MODULE and not cap.supports_vendor_ko:
                reasons.append("HARD_FAIL: backend does not support vendor .ko kernel modules")

            # Hard Constraint 2: Fidelity floor
            max_level = max(cap.execution_levels)
            if max_level < objective.required_fidelity_floor:
                reasons.append(
                    f"HARD_FAIL: max execution level {max_level} < required floor "
                    f"{objective.required_fidelity_floor}"
                )

            # Hard Constraint 3: Target ISA compatibility
            if (
                target_isa != "UNKNOWN"
                and target_isa not in cap.supported_targets
                and isa_prefix not in cap.supported_targets
            ):
                reasons.append(f"HARD_FAIL: target ISA {target_isa!r} unsupported")

            # Hard Constraint 4: Host isolation policy authorization
            op = (
                "dynamic_full_system"
                if 4 in cap.execution_levels
                else "dynamic_privileged"
            )
            try:
                self._policy.authorize_operation(
                    operation=op,
                    input_risk=InputRisk(package["input_risk"]),
                    requested_tier=cap.required_isolation_tier,
                )
            except PolicyViolationError as exc:
                reasons.append(f"HARD_FAIL: isolation policy blocked ({exc})")

            if reasons:
                eliminated.append({"backend_id": cap.backend_id, "reasons": reasons})
                continue

            # Stage 2: Objective-Weighted Soft Ranking (Progressive Fidelity)
            # Prefer backends that match the objective cleanly with strong observability/overlays
            adequate_levels = [lvl for lvl in cap.execution_levels if lvl >= objective.required_fidelity_floor]
            min_adequate_level = min(adequate_levels)
            # Progressive fidelity bonus: for NETWORK_SERVICE (floor 2), favor fast user-space (2-3)
            # For WEB_AUTH / PRIV_ESC (floor 3-4), favor full-system pseudofile/VPN fidelity
            if objective.category == ObjectiveCategory.NETWORK_SERVICE:
                level_bonus = 10 if min_adequate_level <= 3 else 4
            elif objective.category in {ObjectiveCategory.WEB_AUTH, ObjectiveCategory.CONFIG_HANDLING}:
                level_bonus = 10 if (4 in cap.execution_levels and cap.supported_pseudofiles) else 6
            else:
                level_bonus = min_adequate_level * 2

            score = (
                level_bonus * 10
                + cap.observability_score * 3
                + cap.overlay_score * 3
                + (5 if cap.snapshot_support else 0)
            )
            eligible.append(
                {
                    "backend_id": cap.backend_id,
                    "score": score,
                    "selected_level": min_adequate_level,
                    "observability_score": cap.observability_score,
                    "overlay_score": cap.overlay_score,
                }
            )

        # Deterministic sort: highest score -> lexicographic backend_id
        eligible.sort(key=lambda item: (-item["score"], item["backend_id"]))
        selected_id = eligible[0]["backend_id"] if eligible else None

        # Base config populated from static evidence (e.g. detected NVRAM keys)
        base_nvram: dict[str, str] = {}
        if target:
            for k in target.get("metadata", {}).get("nvram_keys", []):
                base_nvram[k] = "192.168.1.1" if "ip" in k.lower() else "apate_default"

        return ExecutionPlan(
            plan_id=new_id("plan"),
            package_id=package["package_id"],
            scope=scope,
            selected_backend_id=selected_id,
            eligible_backends=eligible,
            eliminated_backends=eliminated,
            base_config={"nvram": base_nvram, "pseudofiles": {}, "network": {}},
        )
