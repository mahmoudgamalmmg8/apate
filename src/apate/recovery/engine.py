"""Deterministic Failure Classifier & Single-Delta Adaptive Recovery Engine (Phase 8).

Enforces Section 14 invariants:
- 100% deterministic offline operation without AI.
- Strict Single-Delta Discipline: cold CoW reset + strictly 1 evidence-backed Transformation per retry.
- Deterministic candidate ranking:
    (1) lowest failing milestone (M1..M6)
    (2) earliest causal event timestamp
    (3) lowest fidelity_impact (NATIVE < CONFIG < SUBSTITUTED < SYNTHESIZED < STUB)
    (4) lexicographic tx_id
- Immediate rollback on failure to advance or regression; rejected deltas never retried.
- Quarantine: experiments/<id>/local/ discoveries never auto-promote to kb/general/.
- Hard Stop Conditions: M6/M7 reached, retry budget exhausted, unresolvable_hardware_flag,
  or candidate in objective.forbidden_transformations[].
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from apate.evidence.cas import CASStore
from apate.execution.adapters.base import BackendAdapter
from apate.models.domain import (
    ExecutionAttempt,
    ExecutionPlan,
    FailureSignature,
    Transformation,
)
from apate.models.enums import (
    FIDELITY_IMPACT_RANK,
    MILESTONE_ORDER,
    ComponentRole,
    FidelityImpact,
    KBNamespace,
    Milestone,
)
from apate.planning.matcher import DEFAULT_KB_ROOT


def load_failure_signatures(kb_root: Path | None = None) -> list[FailureSignature]:
    root = kb_root or DEFAULT_KB_ROOT
    raw = yaml.safe_load((root / "signatures" / "signatures.yaml").read_text(encoding="utf-8"))
    return [
        FailureSignature(
            sig_id=s["sig_id"],
            version=s["version"],
            milestone_scope=Milestone(s["milestone_scope"]),
            telemetry_match_rule=s["telemetry_match_rule"],
            root_cause_class=s["root_cause_class"],
            candidate_tx_ids=list(s.get("candidate_tx_ids", [])),
            unresolvable_hardware_flag=bool(s.get("unresolvable_hardware_flag", False)),
            notes=s.get("notes", ""),
        )
        for s in raw.get("signatures", [])
    ]


def load_transformations(
    kb_root: Path | None = None,
    local_kb_dir: Path | None = None,
) -> dict[str, Transformation]:
    """Load peer-reviewed kb/general/ transformations + optional quarantined local overrides."""
    root = kb_root or DEFAULT_KB_ROOT
    tx_map: dict[str, Transformation] = {}
    raw = yaml.safe_load(
        (root / "transformations" / "transformations.yaml").read_text(encoding="utf-8")
    )
    for item in raw.get("transformations", []):
        tx = Transformation(
            tx_id=item["tx_id"],
            version=item["version"],
            activation_evidence_rule=item["activation_evidence_rule"],
            target_component_role=ComponentRole(item["target_component_role"]),
            supported_backends=list(item["supported_backends"]),
            overlay_delta=dict(item["overlay_delta"]),
            validation_probe=item["validation_probe"],
            reversal_method=item["reversal_method"],
            fidelity_impact=FidelityImpact(item["fidelity_impact"]),
            kb_namespace=KBNamespace.GENERAL,
            known_limitations=item.get("known_limitations", ""),
        )
        tx_map[tx.tx_id] = tx

    # Quarantined experiment-local rules (read-only into this experiment; never written to general)
    if local_kb_dir and local_kb_dir.exists():
        for yfile in sorted(local_kb_dir.glob("*.yaml")):
            local_raw = yaml.safe_load(yfile.read_text(encoding="utf-8")) or {}
            for item in local_raw.get("transformations", []):
                tx = Transformation(
                    tx_id=item["tx_id"],
                    version=item.get("version", "local-1"),
                    activation_evidence_rule=item.get("activation_evidence_rule", "local"),
                    target_component_role=ComponentRole(item["target_component_role"]),
                    supported_backends=list(item["supported_backends"]),
                    overlay_delta=dict(item["overlay_delta"]),
                    validation_probe=item.get("validation_probe", "local_probe"),
                    reversal_method=item.get("reversal_method", "drop_local_overlay"),
                    fidelity_impact=FidelityImpact(item.get("fidelity_impact", "SYNTHESIZED")),
                    kb_namespace=KBNamespace.LOCAL,
                    known_limitations=item.get("known_limitations", "Quarantined local rule"),
                )
                tx_map[tx.tx_id] = tx

    return tx_map


def highest_milestone_rank(attempt: ExecutionAttempt) -> int:
    if not attempt.milestones_reached:
        return 0
    return max(MILESTONE_ORDER[m] for m in attempt.milestones_reached)


@dataclass
class RecoveryResult:
    final_plan: ExecutionPlan
    attempts: list[ExecutionAttempt] = field(default_factory=list)
    stop_reason: str = ""
    reached_m6: bool = False
    rejected_tx_ids: list[str] = field(default_factory=list)
    blocked_forbidden_tx_ids: list[str] = field(default_factory=list)


class AdaptiveRecoveryEngine:
    """Deterministic single-delta failure classifier and recovery loop."""

    def __init__(
        self,
        signatures: list[FailureSignature],
        transformations: dict[str, Transformation],
        max_retries: int = 5,
    ) -> None:
        self._signatures = signatures
        self._transformations = transformations
        self.max_retries = max_retries

    def match_signatures(
        self, attempt: ExecutionAttempt
    ) -> list[tuple[FailureSignature, float]]:
        """Match telemetry events against FailureSignatures, returning (sig, earliest_ts)."""
        matches: list[tuple[FailureSignature, float]] = []
        for sig in self._signatures:
            earliest: float | None = None
            for ev in attempt.telemetry_events:
                msg = (
                    f"{ev.get('message', '')} {ev.get('event', '')} "
                    f"{ev.get('interface', '')} {ev.get('stderr', '')}"
                )
                if sig.telemetry_match_rule in msg:
                    ts = float(ev.get("ts", 0.0))
                    if earliest is None or ts < earliest:
                        earliest = ts
            if earliest is not None:
                matches.append((sig, earliest))

        # Deterministic sort: lowest milestone -> earliest timestamp -> sig_id
        matches.sort(key=lambda pair: (MILESTONE_ORDER[pair[0].milestone_scope], pair[1], pair[0].sig_id))
        return matches

    def select_next_delta(
        self,
        matches: list[tuple[FailureSignature, float]],
        plan: ExecutionPlan,
        tried_tx_ids: set[str],
    ) -> tuple[Transformation | None, str | None, list[str]]:
        """Pick strictly one highest-priority safe candidate Transformation.

        Returns (selected_tx, stop_reason_if_any, blocked_forbidden_tx_ids).
        """
        forbidden = set(plan.scope.research_objective.forbidden_transformations)
        blocked: list[str] = []
        candidates: list[tuple[int, float, int, str, Transformation]] = []

        for sig, ts in matches:
            if sig.unresolvable_hardware_flag:
                return None, f"UNRESOLVABLE_HARDWARE:{sig.sig_id}", blocked

            for tx_id in sig.candidate_tx_ids:
                if tx_id in tried_tx_ids:
                    continue
                if tx_id in forbidden:
                    blocked.append(tx_id)
                    continue
                tx = self._transformations.get(tx_id)
                if tx is None:
                    continue
                if (
                    plan.selected_backend_id
                    and plan.selected_backend_id not in tx.supported_backends
                ):
                    continue
                candidates.append(
                    (
                        MILESTONE_ORDER[sig.milestone_scope],
                        ts,
                        FIDELITY_IMPACT_RANK[tx.fidelity_impact],
                        tx.tx_id,
                        tx,
                    )
                )

        if not candidates:
            if blocked:
                return None, f"FORBIDDEN_TRANSFORMATION_BLOCKED:{','.join(blocked)}", blocked
            return None, "NO_SAFE_CANDIDATE_TRANSFORMATION", blocked

        candidates.sort(key=lambda item: (item[0], item[1], item[2], item[3]))
        return candidates[0][4], None, blocked

    def run_with_recovery(
        self,
        experiment_id: str,
        initial_plan: ExecutionPlan,
        adapter: BackendAdapter,
        cas: CASStore,
        runtime_dir: Path,
        timeout_sec: int = 900,
        allow_simulated_execution: bool = False,
        simulated_faults: list[dict[str, Any]] | None = None,
    ) -> RecoveryResult:
        """Execute initial plan and iterate single-delta recovery up to max_retries."""
        current_plan = copy.deepcopy(initial_plan)
        attempts: list[ExecutionAttempt] = []
        tried_tx_ids: set[str] = {t.tx_id for t in current_plan.applied_transformations}
        rejected_tx_ids: list[str] = []
        blocked_forbidden: list[str] = []

        # Attempt 0: Baseline execution
        baseline = adapter.execute(
            experiment_id=experiment_id,
            iteration_idx=0,
            plan=current_plan,
            cas=cas,
            runtime_dir=runtime_dir,
            timeout_sec=timeout_sec,
            allow_simulated_execution=allow_simulated_execution,
            simulated_faults=simulated_faults,
        )
        attempts.append(baseline)
        best_rank = highest_milestone_rank(baseline)

        if Milestone.M6_TARGET_SERVICE_ALIVE in baseline.milestones_reached:
            return RecoveryResult(
                final_plan=current_plan,
                attempts=attempts,
                stop_reason="TARGET_MILESTONE_M6_REACHED",
                reached_m6=True,
            )

        last_attempt = baseline
        for retry_idx in range(1, self.max_retries + 1):
            matches = self.match_signatures(last_attempt)
            if not matches:
                return RecoveryResult(
                    final_plan=current_plan,
                    attempts=attempts,
                    stop_reason="UNCLASSIFIED_FAILURE",
                    reached_m6=False,
                    rejected_tx_ids=rejected_tx_ids,
                    blocked_forbidden_tx_ids=blocked_forbidden,
                )

            last_attempt.failure_sig_id = matches[0][0].sig_id
            next_tx, stop_reason, newly_blocked = self.select_next_delta(
                matches, current_plan, tried_tx_ids
            )
            blocked_forbidden.extend(newly_blocked)

            if next_tx is None:
                return RecoveryResult(
                    final_plan=current_plan,
                    attempts=attempts,
                    stop_reason=stop_reason or "NO_CANDIDATE",
                    reached_m6=False,
                    rejected_tx_ids=rejected_tx_ids,
                    blocked_forbidden_tx_ids=blocked_forbidden,
                )

            tried_tx_ids.add(next_tx.tx_id)
            checkpoint_plan = copy.deepcopy(current_plan)
            candidate_plan = adapter.apply_delta(current_plan, next_tx)

            attempt = adapter.execute(
                experiment_id=experiment_id,
                iteration_idx=retry_idx,
                plan=candidate_plan,
                cas=cas,
                runtime_dir=runtime_dir,
                timeout_sec=timeout_sec,
                allow_simulated_execution=allow_simulated_execution,
                simulated_faults=simulated_faults,
            )
            new_rank = highest_milestone_rank(attempt)

            if new_rank > best_rank:
                # Delta advanced milestones -> accept new checkpoint
                current_plan = candidate_plan
                best_rank = new_rank
                attempts.append(attempt)
                last_attempt = attempt
                if Milestone.M6_TARGET_SERVICE_ALIVE in attempt.milestones_reached:
                    return RecoveryResult(
                        final_plan=current_plan,
                        attempts=attempts,
                        stop_reason="TARGET_MILESTONE_M6_REACHED",
                        reached_m6=True,
                        rejected_tx_ids=rejected_tx_ids,
                        blocked_forbidden_tx_ids=blocked_forbidden,
                    )
            else:
                # No advancement or regression -> immediate rollback to checkpoint
                attempt.rollback_performed = True
                attempts.append(attempt)
                rejected_tx_ids.append(next_tx.tx_id)
                current_plan = checkpoint_plan

        return RecoveryResult(
            final_plan=current_plan,
            attempts=attempts,
            stop_reason="RETRY_BUDGET_EXHAUSTED",
            reached_m6=False,
            rejected_tx_ids=rejected_tx_ids,
            blocked_forbidden_tx_ids=blocked_forbidden,
        )
