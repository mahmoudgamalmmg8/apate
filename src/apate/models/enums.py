"""Canonical enumerations shared across all APATE schemas, storage, and reports."""

from __future__ import annotations

from enum import StrEnum


class EvidenceStatus(StrEnum):
    """Canonical 6-value machine enum for evidence status (Section 11.2)."""

    OBSERVED = "OBSERVED"
    CORROBORATED = "CORROBORATED"
    CORRELATED = "CORRELATED"
    HEURISTIC = "HEURISTIC"
    UNKNOWN = "UNKNOWN"
    CONTRADICTED = "CONTRADICTED"


class ClaimScope(StrEnum):
    """Scope boundary preventing conflation of static headers with physical silicon."""

    DECLARED_EXECUTABLE_FORMAT = "DECLARED_EXECUTABLE_FORMAT"
    INFERRED_RUNTIME_REQUIREMENT = "INFERRED_RUNTIME_REQUIREMENT"
    OBSERVED_EMULATED_BEHAVIOR = "OBSERVED_EMULATED_BEHAVIOR"
    PHYSICAL_HARDWARE_PROPERTY = "PHYSICAL_HARDWARE_PROPERTY"


class ObservationModality(StrEnum):
    """Modality through which an evidence record was acquired."""

    STATIC_STRUCTURAL_DECLARATION = "STATIC_STRUCTURAL_DECLARATION"
    STATIC_HEURISTIC = "STATIC_HEURISTIC"
    RUNTIME_EMULATED_OBSERVATION = "RUNTIME_EMULATED_OBSERVATION"
    EXTERNAL_DOCUMENTATION = "EXTERNAL_DOCUMENTATION"
    PHYSICAL_MEASUREMENT = "PHYSICAL_MEASUREMENT"
    RESEARCHER_OVERRIDE = "RESEARCHER_OVERRIDE"


class InputRisk(StrEnum):
    """Risk classification governing mandatory isolation tier."""

    UNTRUSTED = "UNTRUSTED"
    KNOWN_BENIGN = "KNOWN_BENIGN"


class ComponentRole(StrEnum):
    """Typed firmware component classification."""

    BOOTLOADER = "BOOTLOADER"
    OS_KERNEL = "OS_KERNEL"
    LINUX_USERSPACE = "LINUX_USERSPACE"
    SERVICE_BINARY = "SERVICE_BINARY"
    CONFIG_STORE = "CONFIG_STORE"
    WIRELESS_RADIO_FW = "WIRELESS_RADIO_FW"
    AUXILIARY_MCU_FW = "AUXILIARY_MCU_FW"
    DATA_PARTITION = "DATA_PARTITION"


class DependencyRelation(StrEnum):
    """Typed cross-component dependency edge relations."""

    BOOTS = "BOOTS"
    LOADS_FIRMWARE = "LOADS_FIRMWARE"
    MOUNTS = "MOUNTS"
    EXECUTES = "EXECUTES"
    LINKS_LIBRARY = "LINKS_LIBRARY"
    READS_CONFIG = "READS_CONFIG"
    IPC_COMMUNICATES = "IPC_COMMUNICATES"


class ObjectiveCategory(StrEnum):
    """Researcher security objective categories."""

    WEB_AUTH = "WEB_AUTH"
    NETWORK_SERVICE = "NETWORK_SERVICE"
    CONFIG_HANDLING = "CONFIG_HANDLING"
    PRIV_ESC = "PRIV_ESC"
    KERNEL_MODULE = "KERNEL_MODULE"
    PERIPHERAL_DRIVER = "PERIPHERAL_DRIVER"
    STATIC_AUDIT = "STATIC_AUDIT"


class ClosureMaterialization(StrEnum):
    """How a closure component is materialized during execution."""

    NATIVE = "NATIVE"
    SUBSTITUTED = "SUBSTITUTED"
    SYNTHESIZED = "SYNTHESIZED"


class UnmodeledStatus(StrEnum):
    """Classification of dependencies not materialized natively."""

    STUBBED = "STUBBED"
    MISSING = "MISSING"
    NOT_EXERCISED = "NOT_EXERCISED"


class AdequacyVerdict(StrEnum):
    """Objective-scoped fidelity adequacy verdict."""

    ADEQUATE = "ADEQUATE"
    ADEQUATE_WITH_CAVEATS = "ADEQUATE_WITH_CAVEATS"
    INADEQUATE = "INADEQUATE"
    INDETERMINATE = "INDETERMINATE"


class IsolationTier(StrEnum):
    """Execution isolation tiers enforced by the Policy Engine."""

    TIER_S1_KVM_VM = "TIER_S1_KVM_VM"
    TIER_S2_ROOTLESS_CONTAINER_BENIGN_ONLY = "TIER_S2_ROOTLESS_CONTAINER_BENIGN_ONLY"
    TIER_S3_PROHIBITED = "TIER_S3_PROHIBITED"


class LifecycleState(StrEnum):
    """15 canonical workflow states plus explicit termination states."""

    S1_INTAKE = "S1_INTAKE"
    S2_EXTRACT = "S2_EXTRACT"
    S3_DECOMPOSE_PROFILE = "S3_DECOMPOSE_PROFILE"
    S4_DEFINE_OBJECTIVE_SCOPE = "S4_DEFINE_OBJECTIVE_SCOPE"
    S5_MATCH_BACKEND = "S5_MATCH_BACKEND"
    S6_COMPOSE_CONFIG = "S6_COMPOSE_CONFIG"
    S7_VALIDATE_PLAN = "S7_VALIDATE_PLAN"
    S8_PROVISION_SANDBOX = "S8_PROVISION_SANDBOX"
    S9_EXECUTE_MONITOR = "S9_EXECUTE_MONITOR"
    S10_DIAGNOSE_FAILURE = "S10_DIAGNOSE_FAILURE"
    S11_SINGLE_DELTA_ADAPT = "S11_SINGLE_DELTA_ADAPT"
    S12_INTERACTIVE_WORKSPACE = "S12_INTERACTIVE_WORKSPACE"
    S13_VALIDATE_OBJECTIVE = "S13_VALIDATE_OBJECTIVE"
    S14_FIDELITY_REPORT = "S14_FIDELITY_REPORT"
    S15_CAPSULE_TEARDOWN = "S15_CAPSULE_TEARDOWN"
    TERMINATED_ABORTED = "TERMINATED_ABORTED"
    TERMINATED_ERROR = "TERMINATED_ERROR"


class Milestone(StrEnum):
    """Ordered runtime execution milestones (M1..M7)."""

    M1_CPU_EXEC = "M1_CPU_EXEC"
    M2_KERNEL_BOOT = "M2_KERNEL_BOOT"
    M3_ROOTFS_MOUNT = "M3_ROOTFS_MOUNT"
    M4_INIT_RUNNING = "M4_INIT_RUNNING"
    M5_NETWORK_READY = "M5_NETWORK_READY"
    M6_TARGET_SERVICE_ALIVE = "M6_TARGET_SERVICE_ALIVE"
    M7_OBJECTIVE_PROBED = "M7_OBJECTIVE_PROBED"


MILESTONE_ORDER: dict[Milestone, int] = {
    Milestone.M1_CPU_EXEC: 1,
    Milestone.M2_KERNEL_BOOT: 2,
    Milestone.M3_ROOTFS_MOUNT: 3,
    Milestone.M4_INIT_RUNNING: 4,
    Milestone.M5_NETWORK_READY: 5,
    Milestone.M6_TARGET_SERVICE_ALIVE: 6,
    Milestone.M7_OBJECTIVE_PROBED: 7,
}


class ProbeTier(StrEnum):
    """Four-tier evidential instrumentation & distortion tiers."""

    T1_INTERACTION = "T1_INTERACTION"
    T2_DATAFLOW = "T2_DATAFLOW"
    T3_DIFFERENTIAL_SENSITIVITY = "T3_DIFFERENTIAL_SENSITIVITY"
    T4_GROUND_TRUTH = "T4_GROUND_TRUTH"


class ProbeOutcome(StrEnum):
    """Outcome emitted by a declarative security probe."""

    PASS = "PASS"
    FAIL = "FAIL"
    DISTORTED = "DISTORTED"
    SENSITIVE_CAVEAT = "SENSITIVE_CAVEAT"
    INCONCLUSIVE = "INCONCLUSIVE"


class KBNamespace(StrEnum):
    """Knowledge-base quarantine namespaces."""

    GENERAL = "GENERAL"
    LOCAL = "LOCAL"


class RedactionProfile(StrEnum):
    """Capsule export redaction policy."""

    STRICT_PUBLIC = "STRICT_PUBLIC"
    INTERNAL_LAB = "INTERNAL_LAB"


class ReproducibilityTier(StrEnum):
    """Four-tier reproducibility classification."""

    REPRODUCIBLE_CONFIG = "REPRODUCIBLE_CONFIG"
    REPRODUCIBLE_EXECUTION = "REPRODUCIBLE_EXECUTION"
    REPRODUCIBLE_OBSERVATIONS = "REPRODUCIBLE_OBSERVATIONS"
    DETERMINISTIC_EXECUTION = "DETERMINISTIC_EXECUTION"


class AIMode(StrEnum):
    """Optional AI plugin operating mode (always OFF by default)."""

    OFF = "off"
    LOCAL = "local"
    EXTERNAL = "external"


class FidelityImpact(StrEnum):
    """Fidelity impact rank used for deterministic recovery tie-breaking."""

    NATIVE = "NATIVE"
    CONFIG = "CONFIG"
    SUBSTITUTED = "SUBSTITUTED"
    SYNTHESIZED = "SYNTHESIZED"
    STUB = "STUB"


FIDELITY_IMPACT_RANK: dict[FidelityImpact, int] = {
    FidelityImpact.NATIVE: 1,
    FidelityImpact.CONFIG: 2,
    FidelityImpact.SUBSTITUTED: 3,
    FidelityImpact.SYNTHESIZED: 4,
    FidelityImpact.STUB: 5,
}
