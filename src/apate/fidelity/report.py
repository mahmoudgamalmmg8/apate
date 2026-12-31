"""Five-Axis Objective-Scoped Fidelity Report & Deterministic Adequacy Verdict Matrix (Phase 9).

Strictly forbids aggregate emulation percentages (enforced by FidelityReport schema).
"""

from __future__ import annotations

import html
from typing import Any

from apate.fidelity.probes import extract_tier1_interface_interactions
from apate.models.domain import (
    ExecutionAttempt,
    ExecutionPlan,
    FidelityReport,
    SecurityProbeResult,
    new_id,
)
from apate.models.enums import (
    AdequacyVerdict,
    ClosureMaterialization,
    Milestone,
    ObjectiveCategory,
    ProbeOutcome,
    UnmodeledStatus,
)


def evaluate_adequacy_verdict(
    plan: ExecutionPlan,
    final_attempt: ExecutionAttempt | None,
    probe_results: list[SecurityProbeResult],
    profile_manual_override: bool = False,
) -> tuple[AdequacyVerdict, list[str], list[str], list[str]]:
    """Deterministic Adequacy Verdict Decision Matrix (Section 15.1).

    Returns (verdict, caveats, policy_stamps, human_hw_verification_needed).
    """
    caveats: list[str] = []
    policy_stamps: list[str] = []
    hw_needed: list[str] = []

    if profile_manual_override:
        policy_stamps.append("MANUAL_OVERRIDE_USED")
        caveats.append("Profile includes researcher manual override(s).")

    if final_attempt:
        policy_stamps.extend(final_attempt.policy_stamps)

    # Check static-only objective
    if plan.scope.research_objective.category == ObjectiveCategory.STATIC_AUDIT:
        return (
            AdequacyVerdict.ADEQUATE_WITH_CAVEATS if caveats else AdequacyVerdict.ADEQUATE,
            caveats,
            sorted(set(policy_stamps)),
            hw_needed,
        )

    # 1. No compatible backend selected
    if plan.selected_backend_id is None:
        caveats.append("No available v1 backend satisfied hard constraints for this objective.")
        hw_needed.append("Physical silicon or post-v1 specialized backend required.")
        return (
            AdequacyVerdict.INADEQUATE,
            caveats,
            sorted(set(policy_stamps)),
            hw_needed,
        )

    # 2. Any essential unmodeled dependency is MISSING or STUBBED -> INADEQUATE
    for dep in plan.scope.unmodeled_dependencies:
        if dep.essential and dep.unmodeled_status in {
            UnmodeledStatus.MISSING,
            UnmodeledStatus.STUBBED,
        }:
            caveats.append(
                f"Essential dependency {dep.component_id} ({dep.role.value}) is "
                f"{dep.unmodeled_status.value}."
            )
            hw_needed.append(f"Verify {dep.component_id} on physical hardware.")
            return (
                AdequacyVerdict.INADEQUATE,
                caveats,
                sorted(set(policy_stamps)),
                hw_needed,
            )

    # 3. Target failed to reach M6_TARGET_SERVICE_ALIVE -> INADEQUATE
    if final_attempt is None or Milestone.M6_TARGET_SERVICE_ALIVE not in final_attempt.milestones_reached:
        caveats.append("Target service failed to reach M6_TARGET_SERVICE_ALIVE.")
        return (
            AdequacyVerdict.INADEQUATE,
            caveats,
            sorted(set(policy_stamps)),
            hw_needed,
        )

    # 4. Any probe returned DISTORTED or FAIL -> INADEQUATE
    for pr in probe_results:
        if pr.outcome in {ProbeOutcome.DISTORTED, ProbeOutcome.FAIL}:
            caveats.append(
                f"Security probe '{pr.probe_id}' returned {pr.outcome.value}: "
                f"{pr.evidential_limit_note}"
            )
            return (
                AdequacyVerdict.INADEQUATE,
                caveats,
                sorted(set(policy_stamps)),
                hw_needed,
            )

    # 5. No probes executed or any probe INCONCLUSIVE -> INDETERMINATE
    if not probe_results or any(pr.outcome == ProbeOutcome.INCONCLUSIVE for pr in probe_results):
        caveats.append("Declarative behavioral probes did not complete conclusively.")
        return (
            AdequacyVerdict.INDETERMINATE,
            caveats,
            sorted(set(policy_stamps)),
            hw_needed,
        )

    # 6. Check caveat triggers (SENSITIVE_CAVEAT, substituted/synthesized closure, policy stamps)
    has_caveat = False
    for pr in probe_results:
        if pr.outcome == ProbeOutcome.SENSITIVE_CAVEAT:
            has_caveat = True
            caveats.append(
                f"Probe '{pr.probe_id}' flagged SENSITIVE_CAVEAT: {pr.evidential_limit_note}"
            )
            hw_needed.append(
                f"Confirm factory default / hardware semantics for mocks touched by {pr.probe_id}."
            )

    for item in plan.scope.execution_closure:
        if item.materialization in {
            ClosureMaterialization.SUBSTITUTED,
            ClosureMaterialization.SYNTHESIZED,
        }:
            has_caveat = True
            caveats.append(
                f"Closure component '{item.component_id}' ({item.role.value}) is "
                f"{item.materialization.value}: {item.note}"
            )

    tier1_hits = extract_tier1_interface_interactions(final_attempt)
    if tier1_hits:
        has_caveat = True
        touched = ", ".join(sorted({h["interface"] for h in tier1_hits}))
        caveats.append(f"Tier 1 trace observed interaction with synthesized/mocked interfaces: {touched}")

    if "SIMULATED_EXECUTION_HARNESS" in policy_stamps:
        has_caveat = True
        caveats.append(
            "Execution used --simulate dry-run harness (no live target CPU emulation yet)."
        )
        hw_needed.append(
            "Install qemu-system-x86 and build Tier S1 worker VM images for live dynamic rehosting."
        )

    if any(
        s in policy_stamps
        for s in (
            "MANUAL_OVERRIDE_USED",
            "ISOLATION_DEGRADED",
            "EGRESS_ENABLED",
        )
    ):
        has_caveat = True

    verdict = AdequacyVerdict.ADEQUATE_WITH_CAVEATS if has_caveat else AdequacyVerdict.ADEQUATE
    return verdict, caveats, sorted(set(policy_stamps)), sorted(set(hw_needed))


def build_fidelity_report(
    experiment_id: str,
    profile: dict[str, Any],
    plan: ExecutionPlan,
    attempts: list[ExecutionAttempt],
    probe_results: list[SecurityProbeResult],
) -> FidelityReport:
    """Assemble the 5-Axis Objective-Scoped Fidelity Report (zero aggregate percentages)."""
    final_attempt = attempts[-1] if attempts else None
    verdict, caveats, stamps, hw_needed = evaluate_adequacy_verdict(
        plan=plan,
        final_attempt=final_attempt,
        probe_results=probe_results,
        profile_manual_override=bool(profile.get("manual_override_used", False)),
    )

    structural_presence = {
        "target_component_id": plan.scope.target_component_id,
        "total_components_discovered": len(profile.get("components", [])),
        "closure_component_count": len(plan.scope.execution_closure),
        "static_only_components": list(plan.scope.static_only_components),
    }

    execution_availability = {
        "backend_id": plan.selected_backend_id,
        "attempts_count": len(attempts),
        "milestones_reached": (
            [m.value for m in final_attempt.milestones_reached] if final_attempt else []
        ),
        "exit_status": final_attempt.exit_status if final_attempt else "NOT_EXECUTED",
        "applied_transformations": [t.tx_id for t in plan.applied_transformations],
    }

    behavioral_validation = {
        "probes_executed": len(probe_results),
        "outcomes": {pr.probe_id: pr.outcome.value for pr in probe_results},
        "tier1_interfaces_touched": (
            sorted({h["interface"] for h in extract_tier1_interface_interactions(final_attempt)})
            if final_attempt
            else []
        ),
    }

    ledger: list[dict[str, Any]] = []
    for item in plan.scope.execution_closure:
        ledger.append(
            {
                "component_id": item.component_id,
                "role": item.role.value,
                "status": item.materialization.value,
                "source_tx": item.source_tx,
                "note": item.note,
            }
        )
    for dep in plan.scope.unmodeled_dependencies:
        ledger.append(
            {
                "component_id": dep.component_id,
                "role": dep.role.value,
                "status": dep.unmodeled_status.value,
                "essential": dep.essential,
                "note": dep.impact,
            }
        )

    return FidelityReport(
        report_id=new_id("rep"),
        experiment_id=experiment_id,
        scope_ref=plan.scope.scope_id,
        objective_category=plan.scope.research_objective.category,
        structural_presence=structural_presence,
        execution_availability=execution_availability,
        behavioral_validation=behavioral_validation,
        hardware_kernel_ledger=ledger,
        adequacy_verdict=verdict,
        caveats=caveats,
        policy_stamps=stamps,
        human_hw_verification_needed=hw_needed,
    )


def render_html_report(report: dict[str, Any]) -> str:
    """Render a self-contained static HTML 5-Axis Fidelity Report (zero external CDN assets)."""
    esc = html.escape
    ledger_rows = "\n".join(
        f"<tr><td>{esc(str(row.get('component_id')))}</td>"
        f"<td>{esc(str(row.get('role')))}</td>"
        f"<td><strong>{esc(str(row.get('status')))}</strong></td>"
        f"<td>{esc(str(row.get('note', '')))}</td></tr>"
        for row in report.get("hardware_kernel_ledger", [])
    )
    probe_rows = "\n".join(
        f"<tr><td>{esc(str(pid))}</td><td><strong>{esc(str(out))}</strong></td></tr>"
        for pid, out in report.get("behavioral_validation", {}).get("outcomes", {}).items()
    )
    caveat_items = "\n".join(
        f"<li>{esc(str(c))}</li>" for c in report.get("caveats", [])
    ) or "<li>None</li>"
    hw_items = "\n".join(
        f"<li>{esc(str(h))}</li>" for h in report.get("human_hw_verification_needed", [])
    ) or "<li>None flagged</li>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>APATE Fidelity Report — {esc(report['report_id'])}</title>
<style>
  body {{ font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 960px; color: #1b2430; line-height: 1.5; }}
  h1, h2 {{ border-bottom: 1px solid #d0d7de; padding-bottom: 0.3rem; }}
  .badge {{ display: inline-block; padding: 0.25rem 0.6rem; border-radius: 4px; background: #eef2ff; font-weight: 700; }}
  table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; }}
  th, td {{ border: 1px solid #d0d7de; padding: 0.5rem; text-align: left; }}
  th {{ background: #f6f8fa; }}
  .note {{ font-size: 0.9rem; color: #57606a; }}
</style>
</head>
<body>
<h1>APATE Objective-Scoped Fidelity Report</h1>
<p><strong>Report ID:</strong> {esc(report['report_id'])} |
   <strong>Experiment:</strong> {esc(report['experiment_id'])} |
   <strong>Objective:</strong> {esc(report['objective_category'])}</p>
<p><strong>Adequacy Verdict:</strong> <span class="badge">{esc(report['adequacy_verdict'])}</span></p>
<p class="note">APATE reports five orthogonal axes rather than arbitrary aggregate emulation percentages.</p>

<h2>1. Structural Presence</h2>
<p>Target Component: <code>{esc(str(report['structural_presence'].get('target_component_id')))}</code> |
   Discovered Components: {esc(str(report['structural_presence'].get('total_components_discovered')))}</p>

<h2>2. Execution Availability</h2>
<p>Backend: <code>{esc(str(report['execution_availability'].get('backend_id')))}</code> |
   Status: <code>{esc(str(report['execution_availability'].get('exit_status')))}</code> |
   Milestones: {esc(', '.join(report['execution_availability'].get('milestones_reached', [])))}</p>

<h2>3. Behavioral Validation</h2>
<table>
  <thead><tr><th>Probe ID</th><th>Outcome</th></tr></thead>
  <tbody>{probe_rows or '<tr><td colspan="2">No probes executed</td></tr>'}</tbody>
</table>

<h2>4. Hardware &amp; Kernel Fidelity Ledger</h2>
<table>
  <thead><tr><th>Component</th><th>Role</th><th>Materialization / Status</th><th>Notes</th></tr></thead>
  <tbody>{ledger_rows}</tbody>
</table>

<h2>5. Caveats &amp; Physical Hardware Verification Needed</h2>
<h3>Caveats</h3><ul>{caveat_items}</ul>
<h3>Human / Hardware Verification Needed</h3><ul>{hw_items}</ul>
</body>
</html>
"""
