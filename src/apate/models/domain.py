"""Core domain data models with strict invariant enforcement and JSON Schema export."""

from __future__ import annotations

import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

from apate import __schema_version__
from apate.models.enums import (
    AdequacyVerdict,
    ClaimScope,
    ClosureMaterialization,
    ComponentRole,
    DependencyRelation,
    EvidenceStatus,
    FidelityImpact,
    InputRisk,
    IsolationTier,
    KBNamespace,
    Milestone,
    ObjectiveCategory,
    ObservationModality,
    ProbeOutcome,
    ProbeTier,
    RedactionProfile,
    ReproducibilityTier,
    UnmodeledStatus,
)


class SchemaValidationError(ValueError):
    """Raised when a domain object violates a structural or epistemic invariant."""


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def new_id(prefix: str) -> str:
    """Generate a time-ordered unique identifier."""
    ts_hex = f"{int(time.time() * 1000):012x}"
    rand_hex = uuid.uuid4().hex[:12]
    return f"{prefix}-{ts_hex}-{rand_hex}"


def _serialize(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _serialize(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_serialize(v) for v in obj]
    if hasattr(obj, "value") and isinstance(obj.value, str):
        return obj.value
    return obj


@dataclass
class FirmwarePackage:
    package_id: str
    sha256: str
    size_bytes: int
    original_filename: str
    ingested_at: str
    cas_blob_ref: str
    input_risk: InputRisk = InputRisk.UNTRUSTED
    entropy_summary: dict[str, Any] = field(default_factory=dict)
    container_format: str | None = None
    encryption_status: str = "UNKNOWN"

    def __post_init__(self) -> None:
        self.input_risk = InputRisk(self.input_risk)
        if len(self.sha256) != 64:
            raise SchemaValidationError("sha256 must be a 64-char hex digest")
        if self.size_bytes < 0:
            raise SchemaValidationError("size_bytes must be non-negative")

    def to_dict(self) -> dict[str, Any]:
        return _serialize(asdict(self))


@dataclass
class DetectorProvenance:
    detector_id: str
    tool_name: str
    tool_version: str
    worker_image_digest: str
    parser_library: str
    signature_db_id: str = "none"
    cli_flags: list[str] = field(default_factory=list)
    upstream_commit: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return _serialize(asdict(self))


@dataclass
class EvidenceRecord:
    evidence_id: str
    component_id: str
    claim_key: str
    claim_value: Any
    claim_scope: ClaimScope
    observation_modality: ObservationModality
    origin_artifact: str
    detector_id: str
    evidence_status: EvidenceStatus
    artifact_lineage: list[str] = field(default_factory=list)
    claim_derivation_parents: list[str] = field(default_factory=list)
    conflicts: list[str] = field(default_factory=list)
    notes: str = ""

    def __post_init__(self) -> None:
        self.claim_scope = ClaimScope(self.claim_scope)
        self.observation_modality = ObservationModality(self.observation_modality)
        self.evidence_status = EvidenceStatus(self.evidence_status)

        # Invariant (Section 11.3 #3): Static modalities never establish
        # OBSERVED or CORROBORATED status for PHYSICAL_HARDWARE_PROPERTY.
        static_modalities = {
            ObservationModality.STATIC_STRUCTURAL_DECLARATION,
            ObservationModality.STATIC_HEURISTIC,
        }
        if (
            self.claim_scope == ClaimScope.PHYSICAL_HARDWARE_PROPERTY
            and self.observation_modality in static_modalities
            and self.evidence_status in {EvidenceStatus.OBSERVED, EvidenceStatus.CORROBORATED}
        ):
            raise SchemaValidationError(
                "Static modalities cannot produce OBSERVED or CORROBORATED status "
                "for PHYSICAL_HARDWARE_PROPERTY"
            )
        if self.conflicts and self.evidence_status == EvidenceStatus.CORROBORATED:
            raise SchemaValidationError(
                "EvidenceRecord with unresolved conflicts cannot have status CORROBORATED"
            )

    def to_dict(self) -> dict[str, Any]:
        return _serialize(asdict(self))


@dataclass
class FirmwareComponent:
    component_id: str
    package_id: str
    role: ComponentRole
    origin_span: str
    target_isa: str = "UNKNOWN"
    target_isa_status: EvidenceStatus = EvidenceStatus.UNKNOWN
    abi: str | None = None
    endianness: str | None = None
    bitness: int | None = None
    load_address: str | None = None
    filesystem_type: str | None = None
    extracted_blob_ref: str | None = None
    eligible_strategies: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.role = ComponentRole(self.role)
        self.target_isa_status = EvidenceStatus(self.target_isa_status)

    def to_dict(self) -> dict[str, Any]:
        return _serialize(asdict(self))


@dataclass
class ComponentDependencyEdge:
    edge_id: str
    source_component_id: str
    target_component_id: str
    relation: DependencyRelation
    evidence_ids: list[str]
    interface_path: str | None = None

    def __post_init__(self) -> None:
        self.relation = DependencyRelation(self.relation)
        if not self.evidence_ids:
            raise SchemaValidationError("ComponentDependencyEdge must cite >= 1 EvidenceRecord")

    def to_dict(self) -> dict[str, Any]:
        return _serialize(asdict(self))


@dataclass
class FirmwareProfile:
    profile_id: str
    package_id: str
    schema_version: str = __schema_version__
    created_at: str = field(default_factory=utc_now_iso)
    components: list[FirmwareComponent] = field(default_factory=list)
    component_edges: list[ComponentDependencyEdge] = field(default_factory=list)
    detectors: dict[str, DetectorProvenance] = field(default_factory=dict)
    evidence_records: list[EvidenceRecord] = field(default_factory=list)
    analysis_notes: list[str] = field(default_factory=list)
    blocked_reason: str | None = None
    manual_override_used: bool = False

    def to_dict(self) -> dict[str, Any]:
        return _serialize(asdict(self))


@dataclass
class ResearchObjective:
    objective_id: str
    category: ObjectiveCategory
    required_fidelity_floor: int
    essential_subsystems: list[str]
    probe_suite_refs: list[str] = field(default_factory=list)
    target_service_hint: str | None = None
    forbidden_transformations: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.category = ObjectiveCategory(self.category)
        if not (1 <= self.required_fidelity_floor <= 5):
            raise SchemaValidationError("required_fidelity_floor must be between 1 and 5")

    def to_dict(self) -> dict[str, Any]:
        return _serialize(asdict(self))


@dataclass
class ClosureItem:
    component_id: str
    role: ComponentRole
    materialization: ClosureMaterialization
    blob_ref: str | None = None
    source_tx: str | None = None
    note: str = ""

    def __post_init__(self) -> None:
        self.role = ComponentRole(self.role)
        self.materialization = ClosureMaterialization(self.materialization)

    def to_dict(self) -> dict[str, Any]:
        return _serialize(asdict(self))


@dataclass
class UnmodeledDependency:
    component_id: str
    role: ComponentRole
    unmodeled_status: UnmodeledStatus
    essential: bool = False
    impact: str = ""

    def __post_init__(self) -> None:
        self.role = ComponentRole(self.role)
        self.unmodeled_status = UnmodeledStatus(self.unmodeled_status)

    def to_dict(self) -> dict[str, Any]:
        return _serialize(asdict(self))


@dataclass
class ExperimentScope:
    scope_id: str
    research_objective: ResearchObjective
    target_component_id: str
    execution_closure: list[ClosureItem] = field(default_factory=list)
    unmodeled_dependencies: list[UnmodeledDependency] = field(default_factory=list)
    static_only_components: list[str] = field(default_factory=list)
    rationale: str = ""

    def __post_init__(self) -> None:
        if not self.target_component_id:
            raise SchemaValidationError("v1 ExperimentScope requires exactly one target_component_id")

    def to_dict(self) -> dict[str, Any]:
        return _serialize(asdict(self))


@dataclass
class BackendCapability:
    backend_id: str
    version: str
    supported_domains: list[str]
    supported_targets: list[str]
    execution_levels: list[int]
    supports_vendor_ko: bool
    privilege_model: str
    required_isolation_tier: IsolationTier
    instrumentation_tiers: list[str]
    supported_pseudofiles: list[str] = field(default_factory=list)
    snapshot_support: bool = False
    observability_score: int = 5
    overlay_score: int = 5
    known_limitations: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.required_isolation_tier = IsolationTier(self.required_isolation_tier)

    def to_dict(self) -> dict[str, Any]:
        return _serialize(asdict(self))


@dataclass
class Transformation:
    tx_id: str
    version: str
    activation_evidence_rule: str
    target_component_role: ComponentRole
    supported_backends: list[str]
    overlay_delta: dict[str, Any]
    validation_probe: str
    reversal_method: str
    fidelity_impact: FidelityImpact
    kb_namespace: KBNamespace = KBNamespace.GENERAL
    known_limitations: str = ""

    def __post_init__(self) -> None:
        self.target_component_role = ComponentRole(self.target_component_role)
        self.fidelity_impact = FidelityImpact(self.fidelity_impact)
        self.kb_namespace = KBNamespace(self.kb_namespace)

    def to_dict(self) -> dict[str, Any]:
        return _serialize(asdict(self))


@dataclass
class FailureSignature:
    sig_id: str
    version: str
    milestone_scope: Milestone
    telemetry_match_rule: str
    root_cause_class: str
    candidate_tx_ids: list[str]
    unresolvable_hardware_flag: bool = False
    notes: str = ""

    def __post_init__(self) -> None:
        self.milestone_scope = Milestone(self.milestone_scope)

    def to_dict(self) -> dict[str, Any]:
        return _serialize(asdict(self))


@dataclass
class ExecutionPlan:
    plan_id: str
    package_id: str
    scope: ExperimentScope
    selected_backend_id: str | None
    eligible_backends: list[dict[str, Any]] = field(default_factory=list)
    eliminated_backends: list[dict[str, Any]] = field(default_factory=list)
    base_config: dict[str, Any] = field(default_factory=dict)
    applied_transformations: list[Transformation] = field(default_factory=list)
    rtc_seed_iso: str = "2024-01-01T00:00:00+00:00"
    rng_seed: int = 1337
    isolation_tier: IsolationTier = IsolationTier.TIER_S1_KVM_VM
    created_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        self.isolation_tier = IsolationTier(self.isolation_tier)

    def to_dict(self) -> dict[str, Any]:
        return _serialize(asdict(self))


@dataclass
class ExecutionAttempt:
    attempt_id: str
    experiment_id: str
    iteration_idx: int
    plan_ref: str
    vm_profile: str
    isolation_tier_used: IsolationTier
    milestones_reached: list[Milestone] = field(default_factory=list)
    exit_status: str = "PENDING"
    console_blob_ref: str | None = None
    interface_trace_ref: str | None = None
    applied_tx_id: str | None = None
    rollback_performed: bool = False
    failure_sig_id: str | None = None
    peak_rss_mb: float | None = None
    wall_time_sec: float = 0.0
    service_port_map: dict[str, Any] = field(default_factory=dict)
    policy_stamps: list[str] = field(default_factory=list)
    telemetry_events: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.isolation_tier_used = IsolationTier(self.isolation_tier_used)
        self.milestones_reached = [Milestone(m) for m in self.milestones_reached]

    def to_dict(self) -> dict[str, Any]:
        return _serialize(asdict(self))


@dataclass
class SecurityProbeResult:
    probe_id: str
    objective_category: ObjectiveCategory
    tier: ProbeTier
    outcome: ProbeOutcome
    steps_executed: list[dict[str, Any]] = field(default_factory=list)
    assertions_evaluated: list[dict[str, Any]] = field(default_factory=list)
    perturbation_deltas: list[dict[str, Any]] = field(default_factory=list)
    touched_mocks: list[str] = field(default_factory=list)
    evidential_limit_note: str = ""

    def __post_init__(self) -> None:
        self.objective_category = ObjectiveCategory(self.objective_category)
        self.tier = ProbeTier(self.tier)
        self.outcome = ProbeOutcome(self.outcome)

    def to_dict(self) -> dict[str, Any]:
        return _serialize(asdict(self))


FORBIDDEN_PERCENTAGE_KEYS = {
    "emulation_percentage",
    "overall_fidelity_percent",
    "fidelity_score_pct",
    "aggregate_percentage",
}


@dataclass
class FidelityReport:
    report_id: str
    experiment_id: str
    scope_ref: str
    objective_category: ObjectiveCategory
    structural_presence: dict[str, Any]
    execution_availability: dict[str, Any]
    behavioral_validation: dict[str, Any]
    hardware_kernel_ledger: list[dict[str, Any]]
    adequacy_verdict: AdequacyVerdict
    caveats: list[str] = field(default_factory=list)
    policy_stamps: list[str] = field(default_factory=list)
    human_hw_verification_needed: list[str] = field(default_factory=list)
    created_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        self.objective_category = ObjectiveCategory(self.objective_category)
        self.adequacy_verdict = AdequacyVerdict(self.adequacy_verdict)
        for section in (
            self.structural_presence,
            self.execution_availability,
            self.behavioral_validation,
        ):
            for bad_key in FORBIDDEN_PERCENTAGE_KEYS:
                if bad_key in section:
                    raise SchemaValidationError(
                        f"Aggregate emulation percentage field '{bad_key}' is schema-forbidden"
                    )

    def to_dict(self) -> dict[str, Any]:
        return _serialize(asdict(self))


@dataclass
class ReplayProvenance:
    replay_id: str
    replayed_at: str
    host_os: str
    host_kernel: str
    isolation_tier_used: IsolationTier
    rebuilt_drift: list[str] = field(default_factory=list)
    milestones_reached: list[str] = field(default_factory=list)
    policy_overrides_applied: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.isolation_tier_used = IsolationTier(self.isolation_tier_used)

    def to_dict(self) -> dict[str, Any]:
        return _serialize(asdict(self))


@dataclass
class ExperimentCapsule:
    capsule_id: str
    ro_crate_version: str
    firmware_sha256: str
    redaction_profile: RedactionProfile
    redaction_manifest: dict[str, Any]
    host_hypervisor_meta: dict[str, Any]
    worker_recipe_hashes: dict[str, str]
    worker_image_digests: dict[str, str]
    rtc_rng_seeds: dict[str, Any]
    multi_run_stats: dict[str, Any]
    reproducibility_tier: ReproducibilityTier
    replay_provenance: list[ReplayProvenance] = field(default_factory=list)
    embedded_firmware_ref: str | None = None
    manifest_signature: str | None = None
    created_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        self.redaction_profile = RedactionProfile(self.redaction_profile)
        self.reproducibility_tier = ReproducibilityTier(self.reproducibility_tier)

    def to_dict(self) -> dict[str, Any]:
        return _serialize(asdict(self))


@dataclass
class AIProposal:
    proposal_id: str
    candidate_tx_id: str | None
    overlay_delta: dict[str, Any]
    rationale: str
    source: str = "ai_proposal"
    evidence_status: EvidenceStatus = EvidenceStatus.HEURISTIC
    verified_by_probe: bool = False

    def __post_init__(self) -> None:
        self.evidence_status = EvidenceStatus(self.evidence_status)
        if self.source != "ai_proposal":
            raise SchemaValidationError("AIProposal source must be 'ai_proposal'")
        if not self.verified_by_probe and self.evidence_status != EvidenceStatus.HEURISTIC:
            raise SchemaValidationError(
                "Unverified AIProposal MUST remain EvidenceStatus.HEURISTIC"
            )

    def to_dict(self) -> dict[str, Any]:
        return _serialize(asdict(self))


def export_json_schema() -> dict[str, Any]:
    """Emit Draft 2020-12 JSON Schema covering canonical enums and core contracts."""
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://apate.local/schemas/v1.1/core.schema.json",
        "title": "APATE Core Domain Schema",
        "version": __schema_version__,
        "$defs": {
            "EvidenceStatus": {"type": "string", "enum": [e.value for e in EvidenceStatus]},
            "ClaimScope": {"type": "string", "enum": [e.value for e in ClaimScope]},
            "ObservationModality": {
                "type": "string",
                "enum": [e.value for e in ObservationModality],
            },
            "ComponentRole": {"type": "string", "enum": [e.value for e in ComponentRole]},
            "ObjectiveCategory": {"type": "string", "enum": [e.value for e in ObjectiveCategory]},
            "AdequacyVerdict": {"type": "string", "enum": [e.value for e in AdequacyVerdict]},
            "IsolationTier": {"type": "string", "enum": [e.value for e in IsolationTier]},
            "ProbeOutcome": {"type": "string", "enum": [e.value for e in ProbeOutcome]},
            "RedactionProfile": {"type": "string", "enum": [e.value for e in RedactionProfile]},
        },
    }
