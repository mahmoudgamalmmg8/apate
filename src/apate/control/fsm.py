"""Transactional 15-state Workflow State Machine (S1..S15)."""

from __future__ import annotations

from apate.evidence.db import ApateDatabase
from apate.models.domain import utc_now_iso
from apate.models.enums import LifecycleState


class IllegalStateTransitionError(RuntimeError):
    """Raised when attempting an illegal workflow FSM transition."""


ALLOWED_TRANSITIONS: dict[LifecycleState, set[LifecycleState]] = {
    LifecycleState.S1_INTAKE: {
        LifecycleState.S2_EXTRACT,
        LifecycleState.TERMINATED_ABORTED,
        LifecycleState.TERMINATED_ERROR,
    },
    LifecycleState.S2_EXTRACT: {
        LifecycleState.S3_DECOMPOSE_PROFILE,
        LifecycleState.TERMINATED_ABORTED,
        LifecycleState.TERMINATED_ERROR,
    },
    LifecycleState.S3_DECOMPOSE_PROFILE: {
        LifecycleState.S4_DEFINE_OBJECTIVE_SCOPE,
        LifecycleState.S14_FIDELITY_REPORT,
        LifecycleState.TERMINATED_ABORTED,
        LifecycleState.TERMINATED_ERROR,
    },
    LifecycleState.S4_DEFINE_OBJECTIVE_SCOPE: {
        LifecycleState.S5_MATCH_BACKEND,
        LifecycleState.TERMINATED_ABORTED,
        LifecycleState.TERMINATED_ERROR,
    },
    LifecycleState.S5_MATCH_BACKEND: {
        LifecycleState.S6_COMPOSE_CONFIG,
        LifecycleState.S14_FIDELITY_REPORT,
        LifecycleState.TERMINATED_ABORTED,
        LifecycleState.TERMINATED_ERROR,
    },
    LifecycleState.S6_COMPOSE_CONFIG: {
        LifecycleState.S7_VALIDATE_PLAN,
        LifecycleState.TERMINATED_ABORTED,
        LifecycleState.TERMINATED_ERROR,
    },
    LifecycleState.S7_VALIDATE_PLAN: {
        LifecycleState.S8_PROVISION_SANDBOX,
        LifecycleState.S14_FIDELITY_REPORT,
        LifecycleState.TERMINATED_ABORTED,
        LifecycleState.TERMINATED_ERROR,
    },
    LifecycleState.S8_PROVISION_SANDBOX: {
        LifecycleState.S9_EXECUTE_MONITOR,
        LifecycleState.TERMINATED_ABORTED,
        LifecycleState.TERMINATED_ERROR,
    },
    LifecycleState.S9_EXECUTE_MONITOR: {
        LifecycleState.S10_DIAGNOSE_FAILURE,
        LifecycleState.S12_INTERACTIVE_WORKSPACE,
        LifecycleState.S13_VALIDATE_OBJECTIVE,
        LifecycleState.S14_FIDELITY_REPORT,
        LifecycleState.TERMINATED_ABORTED,
        LifecycleState.TERMINATED_ERROR,
    },
    LifecycleState.S10_DIAGNOSE_FAILURE: {
        LifecycleState.S11_SINGLE_DELTA_ADAPT,
        LifecycleState.S14_FIDELITY_REPORT,
        LifecycleState.TERMINATED_ABORTED,
        LifecycleState.TERMINATED_ERROR,
    },
    LifecycleState.S11_SINGLE_DELTA_ADAPT: {
        LifecycleState.S9_EXECUTE_MONITOR,
        LifecycleState.S14_FIDELITY_REPORT,
        LifecycleState.TERMINATED_ABORTED,
        LifecycleState.TERMINATED_ERROR,
    },
    LifecycleState.S12_INTERACTIVE_WORKSPACE: {
        LifecycleState.S13_VALIDATE_OBJECTIVE,
        LifecycleState.S14_FIDELITY_REPORT,
        LifecycleState.S15_CAPSULE_TEARDOWN,
        LifecycleState.TERMINATED_ABORTED,
        LifecycleState.TERMINATED_ERROR,
    },
    LifecycleState.S13_VALIDATE_OBJECTIVE: {
        LifecycleState.S14_FIDELITY_REPORT,
        LifecycleState.TERMINATED_ABORTED,
        LifecycleState.TERMINATED_ERROR,
    },
    LifecycleState.S14_FIDELITY_REPORT: {
        LifecycleState.S15_CAPSULE_TEARDOWN,
        LifecycleState.TERMINATED_ABORTED,
        LifecycleState.TERMINATED_ERROR,
    },
    LifecycleState.S15_CAPSULE_TEARDOWN: set(),
    LifecycleState.TERMINATED_ABORTED: set(),
    LifecycleState.TERMINATED_ERROR: set(),
}


class WorkflowFSM:
    """Persists and validates transitions for an experiment."""

    def __init__(self, db: ApateDatabase) -> None:
        self._db = db

    def current_state(self, experiment_id: str) -> LifecycleState:
        exp = self._db.get_experiment(experiment_id)
        if not exp:
            raise KeyError(f"Unknown experiment: {experiment_id}")
        return LifecycleState(exp["current_state"])

    def transition(self, experiment_id: str, to_state: LifecycleState, reason: str = "") -> None:
        target = LifecycleState(to_state)
        now = utc_now_iso()
        with self._db.transaction() as conn:
            row = conn.execute(
                "SELECT current_state FROM experiments WHERE experiment_id = ?",
                (experiment_id,),
            ).fetchone()
            if not row:
                raise KeyError(f"Unknown experiment: {experiment_id}")
            current = LifecycleState(row["current_state"])
            if target not in ALLOWED_TRANSITIONS[current]:
                raise IllegalStateTransitionError(
                    f"Illegal FSM transition for {experiment_id}: {current.value} -> {target.value}"
                )
            conn.execute(
                "UPDATE experiments SET current_state = ?, updated_at = ? WHERE experiment_id = ?",
                (target.value, now, experiment_id),
            )
            conn.execute(
                """
                INSERT INTO fsm_transitions (
                    experiment_id, from_state, to_state, reason, transitioned_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (experiment_id, current.value, target.value, reason, now),
            )
