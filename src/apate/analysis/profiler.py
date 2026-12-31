"""Component-scoped W3C PROV-DM Evidence-Independence Profiler (Section 11.3).

Rules strictly enforced:
1. Cross-component evidence NEVER corroborates another component's claim.
2. Two records supporting the exact same (component_id, claim_key, claim_scope) upgrade to
   CORROBORATED ONLY if ALL four conditions hold:
   (a) Neither is an ancestor/descendant of the other in claim_derivation_parents[];
   (b) Distinct origin_artifact byte spans/artifacts OR distinct observation modalities;
   (c) Different parser_library AND signature_db_id in DetectorProvenance (unless modalities differ);
   (d) Zero unresolved conflicts[].
3. Shared parser_library / signature_db_id / identical origin_artifact caps status at CORRELATED.
4. Conflicting values for the same (component_id, claim_key) mark records CONTRADICTED.
5. Static modalities can NEVER assert OBSERVED or CORROBORATED for PHYSICAL_HARDWARE_PROPERTY.
6. Append-only RESEARCHER_OVERRIDE resolves conflicts/unknowns without mutating history.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from apate.brokers.artifact_broker import BrokerSessionResult
from apate.models.domain import (
    ComponentDependencyEdge,
    DetectorProvenance,
    EvidenceRecord,
    FirmwareComponent,
    FirmwareProfile,
    new_id,
)
from apate.models.enums import (
    ClaimScope,
    ComponentRole,
    DependencyRelation,
    EvidenceStatus,
    ObservationModality,
)


def _is_ancestor(
    candidate_ancestor: str,
    node_id: str,
    parent_map: dict[str, list[str]],
) -> bool:
    visited: set[str] = set()
    stack = list(parent_map.get(node_id, []))
    while stack:
        cur = stack.pop()
        if cur == candidate_ancestor:
            return True
        if cur not in visited:
            visited.add(cur)
            stack.extend(parent_map.get(cur, []))
    return False


def _records_are_independent(
    r1: EvidenceRecord,
    r2: EvidenceRecord,
    detectors: dict[str, DetectorProvenance],
    parent_map: dict[str, list[str]],
) -> bool:
    """Evaluate the 4-part Formal Within-Component Independence Criterion."""
    if r1.component_id != r2.component_id or r1.claim_key != r2.claim_key:
        return False
    if r1.conflicts or r2.conflicts:
        return False

    # Condition 1: No claim-derivation ancestry between records
    if _is_ancestor(r1.evidence_id, r2.evidence_id, parent_map) or _is_ancestor(
        r2.evidence_id, r1.evidence_id, parent_map
    ):
        return False

    # Condition 2: Distinct origin_artifact OR distinct observation modality
    distinct_modality = r1.observation_modality != r2.observation_modality
    distinct_artifact = r1.origin_artifact != r2.origin_artifact
    if not (distinct_modality or distinct_artifact):
        return False

    # Condition 3: Different parser_library and signature_db_id (when both use static parsers)
    d1 = detectors.get(r1.detector_id)
    d2 = detectors.get(r2.detector_id)
    if d1 and d2:
        if d1.parser_library == d2.parser_library and not distinct_modality:
            return False
        if (
            d1.signature_db_id != "none"
            and d1.signature_db_id == d2.signature_db_id
            and not distinct_modality
        ):
            return False

    return True


def evaluate_evidence_statuses(
    records: list[EvidenceRecord],
    detectors: dict[str, DetectorProvenance],
) -> list[EvidenceRecord]:
    """Recompute canonical EvidenceStatus across all component-scoped claims."""
    parent_map = {r.evidence_id: list(r.claim_derivation_parents) for r in records}
    grouped: dict[tuple[str, str], list[EvidenceRecord]] = defaultdict(list)
    for rec in records:
        grouped[(rec.component_id, rec.claim_key)].append(rec)

    evaluated: list[EvidenceRecord] = []
    for (_comp_id, _claim_key), group in grouped.items():
        # Check if there is an explicit RESEARCHER_OVERRIDE resolving this claim
        overrides = [
            r for r in group if r.observation_modality == ObservationModality.RESEARCHER_OVERRIDE
        ]
        non_overrides = [
            r for r in group if r.observation_modality != ObservationModality.RESEARCHER_OVERRIDE
        ]

        distinct_values = {str(r.claim_value) for r in non_overrides}
        has_conflict = len(distinct_values) > 1

        if has_conflict and not overrides:
            all_ids = [r.evidence_id for r in non_overrides]
            for r in non_overrides:
                r.conflicts = [eid for eid in all_ids if eid != r.evidence_id]
                r.evidence_status = EvidenceStatus.CONTRADICTED
                evaluated.append(r)
            continue

        # No unresolved conflict across non_overrides
        for r in non_overrides:
            if r.observation_modality == ObservationModality.STATIC_HEURISTIC:
                r.evidence_status = EvidenceStatus.HEURISTIC
            elif (
                r.claim_scope == ClaimScope.PHYSICAL_HARDWARE_PROPERTY
                and r.observation_modality
                in {
                    ObservationModality.STATIC_STRUCTURAL_DECLARATION,
                    ObservationModality.STATIC_HEURISTIC,
                }
            ):
                r.evidence_status = EvidenceStatus.HEURISTIC
            else:
                peers = [
                    other
                    for other in non_overrides
                    if other.evidence_id != r.evidence_id
                    and str(other.claim_value) == str(r.claim_value)
                    and other.observation_modality != ObservationModality.STATIC_HEURISTIC
                ]
                if not peers:
                    r.evidence_status = EvidenceStatus.OBSERVED
                else:
                    independent = any(
                        _records_are_independent(r, other, detectors, parent_map)
                        for other in peers
                    )
                    r.evidence_status = (
                        EvidenceStatus.CORROBORATED if independent else EvidenceStatus.CORRELATED
                    )
            evaluated.append(r)

        for ov in overrides:
            ov.evidence_status = EvidenceStatus.OBSERVED
            evaluated.append(ov)

    return evaluated


def synthesize_profile_from_broker(
    package_id: str,
    broker_result: BrokerSessionResult,
) -> FirmwareProfile:
    """Construct a component-scoped PROV-DM FirmwareProfile from verified Broker output."""
    if not broker_result.metadata_records:
        return FirmwareProfile(
            profile_id=new_id("prof"),
            package_id=package_id,
            blocked_reason="EMPTY_ANALYSIS_MANIFEST",
            analysis_notes=["No metadata manifest emitted by Analysis VM."],
        )

    manifest = broker_result.metadata_records[-1]
    detectors: dict[str, DetectorProvenance] = {
        det_id: DetectorProvenance(
            detector_id=det["detector_id"],
            tool_name=det["tool_name"],
            tool_version=det["tool_version"],
            worker_image_digest=det["worker_image_digest"],
            parser_library=det["parser_library"],
            signature_db_id=det.get("signature_db_id", "none"),
        )
        for det_id, det in manifest.get("detectors", {}).items()
    }

    raw_evidence: list[EvidenceRecord] = []
    for ev in manifest.get("evidence_records", []):
        modality = ObservationModality(ev["observation_modality"])
        initial_status = (
            EvidenceStatus.HEURISTIC
            if modality == ObservationModality.STATIC_HEURISTIC
            else EvidenceStatus.OBSERVED
        )
        raw_evidence.append(
            EvidenceRecord(
                evidence_id=ev["evidence_id"],
                component_id=ev["component_id"],
                claim_key=ev["claim_key"],
                claim_value=ev["claim_value"],
                claim_scope=ClaimScope(ev["claim_scope"]),
                observation_modality=modality,
                origin_artifact=ev["origin_artifact"],
                detector_id=ev["detector_id"],
                evidence_status=initial_status,
                artifact_lineage=list(ev.get("artifact_lineage", [])),
                claim_derivation_parents=list(ev.get("claim_derivation_parents", [])),
                notes=ev.get("notes", ""),
            )
        )

    evaluated_evidence = evaluate_evidence_statuses(raw_evidence, detectors)

    # Index best status per (component_id, target_isa)
    isa_status_map: dict[str, tuple[str, EvidenceStatus]] = {}
    status_priority = {
        EvidenceStatus.CONTRADICTED: 6,
        EvidenceStatus.CORROBORATED: 5,
        EvidenceStatus.OBSERVED: 4,
        EvidenceStatus.CORRELATED: 3,
        EvidenceStatus.HEURISTIC: 2,
        EvidenceStatus.UNKNOWN: 1,
    }
    for rec in evaluated_evidence:
        if rec.claim_key == "target_isa":
            prev = isa_status_map.get(rec.component_id)
            if prev is None or status_priority[rec.evidence_status] > status_priority[prev[1]]:
                isa_status_map[rec.component_id] = (str(rec.claim_value), rec.evidence_status)

    components: list[FirmwareComponent] = []
    for comp in manifest.get("components", []):
        cid = comp["component_id"]
        isa_val, isa_status = isa_status_map.get(
            cid, (comp.get("target_isa", "UNKNOWN"), EvidenceStatus.UNKNOWN)
        )
        role = ComponentRole(comp["role"])
        strategies: list[str] = []
        if role == ComponentRole.LINUX_USERSPACE:
            strategies = ["penguin", "firmenstein", "direct-qemu"]
        elif role == ComponentRole.SERVICE_BINARY:
            strategies = ["firmenstein", "direct-qemu"]

        components.append(
            FirmwareComponent(
                component_id=cid,
                package_id=package_id,
                role=role,
                origin_span=comp["origin_span"],
                target_isa=isa_val,
                target_isa_status=isa_status,
                abi=comp.get("abi"),
                endianness=comp.get("endianness"),
                bitness=comp.get("bitness"),
                load_address=comp.get("load_address"),
                filesystem_type=comp.get("filesystem_type"),
                extracted_blob_ref=comp.get("extracted_blob_ref"),
                eligible_strategies=strategies,
                metadata=dict(comp.get("metadata", {})),
            )
        )

    edges: list[ComponentDependencyEdge] = [
        ComponentDependencyEdge(
            edge_id=edge["edge_id"],
            source_component_id=edge["source_component_id"],
            target_component_id=edge["target_component_id"],
            relation=DependencyRelation(edge["relation"]),
            evidence_ids=list(edge["evidence_ids"]),
            interface_path=edge.get("interface_path"),
        )
        for edge in manifest.get("component_edges", [])
    ]

    return FirmwareProfile(
        profile_id=new_id("prof"),
        package_id=package_id,
        components=components,
        component_edges=edges,
        detectors=detectors,
        evidence_records=evaluated_evidence,
        analysis_notes=list(manifest.get("analysis_notes", [])),
        blocked_reason=manifest.get("blocked_reason"),
    )


def apply_researcher_override(
    profile_dict: dict[str, Any],
    component_id: str,
    claim_key: str,
    claim_value: str,
    reason: str,
) -> dict[str, Any]:
    """Append a RESEARCHER_OVERRIDE record without mutating historical evidence."""
    component_ids = {c["component_id"] for c in profile_dict.get("components", [])}
    if component_id not in component_ids:
        raise KeyError(f"Unknown component_id in profile: {component_id}")

    det_id = "det-researcher-override"
    profile_dict.setdefault("detectors", {})[det_id] = {
        "detector_id": det_id,
        "tool_name": "researcher-cli-override",
        "tool_version": "1.0.0",
        "worker_image_digest": "manual",
        "parser_library": "human",
        "signature_db_id": "none",
    }

    override_record = {
        "evidence_id": new_id("ev-override"),
        "component_id": component_id,
        "claim_key": claim_key,
        "claim_value": claim_value,
        "claim_scope": ClaimScope.DECLARED_EXECUTABLE_FORMAT.value,
        "observation_modality": ObservationModality.RESEARCHER_OVERRIDE.value,
        "origin_artifact": "researcher_cli_override",
        "detector_id": det_id,
        "evidence_status": EvidenceStatus.OBSERVED.value,
        "artifact_lineage": [],
        "claim_derivation_parents": [],
        "conflicts": [],
        "notes": f"MANUAL_OVERRIDE_USED: {reason}",
    }
    profile_dict.setdefault("evidence_records", []).append(override_record)
    profile_dict["manual_override_used"] = True

    if claim_key == "target_isa":
        for comp in profile_dict.get("components", []):
            if comp["component_id"] == component_id:
                comp["target_isa"] = claim_value
                comp["target_isa_status"] = EvidenceStatus.OBSERVED.value
    return profile_dict
