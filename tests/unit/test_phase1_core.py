"""Phase 1 tests: Canonical enums, domain invariants, 5-control CAS immutability, FSM, Policy."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from apate.control.fsm import IllegalStateTransitionError, WorkflowFSM
from apate.control.policy import PolicyEngine, PolicyViolationError
from apate.evidence.cas import CASIntegrityViolation, CASStore
from apate.evidence.db import ApateDatabase
from apate.models.domain import (
    EvidenceRecord,
    FidelityReport,
    SchemaValidationError,
    export_json_schema,
    utc_now_iso,
)
from apate.models.enums import (
    AdequacyVerdict,
    AIMode,
    ClaimScope,
    EvidenceStatus,
    InputRisk,
    IsolationTier,
    LifecycleState,
    ObjectiveCategory,
    ObservationModality,
)


class TestPhase1Core(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.db = ApateDatabase(self.root / "apate.sqlite3")
        self.cas = CASStore(self.root / "cas", self.db)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_static_modality_cannot_prove_physical_hardware(self) -> None:
        with self.assertRaises(SchemaValidationError):
            EvidenceRecord(
                evidence_id="ev-bad",
                component_id="comp-1",
                claim_key="soc_die",
                claim_value="MT7620",
                claim_scope=ClaimScope.PHYSICAL_HARDWARE_PROPERTY,
                observation_modality=ObservationModality.STATIC_STRUCTURAL_DECLARATION,
                origin_artifact="header",
                detector_id="det-1",
                evidence_status=EvidenceStatus.OBSERVED,
            )

    def test_fidelity_report_forbids_aggregate_percentage(self) -> None:
        with self.assertRaises(SchemaValidationError):
            FidelityReport(
                report_id="rep-1",
                experiment_id="exp-1",
                scope_ref="scope-1",
                objective_category=ObjectiveCategory.WEB_AUTH,
                structural_presence={"emulation_percentage": 85},
                execution_availability={},
                behavioral_validation={},
                hardware_kernel_ledger=[],
                adequacy_verdict=AdequacyVerdict.ADEQUATE,
            )

    def test_json_schema_exports_canonical_six_evidence_statuses(self) -> None:
        schema = export_json_schema()
        self.assertEqual(
            set(schema["$defs"]["EvidenceStatus"]["enum"]),
            {"OBSERVED", "CORROBORATED", "CORRELATED", "HEURISTIC", "UNKNOWN", "CONTRADICTED"},
        )

    def test_cas_write_once_and_tamper_detection(self) -> None:
        fw = self.root / "sample.bin"
        fw.write_bytes(b"APATE_FIRMWARE_PAYLOAD_V1")
        digest, size = self.cas.put_file(fw, blob_type="original_firmware")
        self.assertEqual(size, 25)
        # Re-ingesting identical bytes succeeds without overwriting
        digest2, _ = self.cas.put_bytes(b"APATE_FIRMWARE_PAYLOAD_V1", blob_type="original_firmware")
        self.assertEqual(digest, digest2)

        # Ledger clean initially
        audit = self.cas.verify_ledger()
        self.assertTrue(audit["ok"])
        self.assertEqual(audit["objects_checked"], 1)

        # Simulate on-disk bit flip -> read-time verification AND ledger must fail!
        blob_path = self.cas.get_verified_path(digest)
        os.chmod(blob_path, 0o600)
        blob_path.write_bytes(b"TAMPERED_FIRMWARE_PAYLOAD")
        os.chmod(blob_path, 0o444)

        with self.assertRaises(CASIntegrityViolation):
            self.cas.get_verified_path(digest)
        self.assertFalse(self.cas.verify_ledger()["ok"])

    def test_fsm_enforces_legal_transitions(self) -> None:
        self.db.save_package(
            {
                "package_id": "pkg-1",
                "sha256": "a" * 64,
                "size_bytes": 10,
                "original_filename": "x.bin",
                "input_risk": "UNTRUSTED",
                "cas_blob_ref": "a" * 64,
                "ingested_at": utc_now_iso(),
            }
        )
        self.db.create_experiment("exp-1", "pkg-1", None, LifecycleState.S1_INTAKE.value, utc_now_iso())
        fsm = WorkflowFSM(self.db)
        fsm.transition("exp-1", LifecycleState.S2_EXTRACT, "ok")
        self.assertEqual(fsm.current_state("exp-1"), LifecycleState.S2_EXTRACT)

        with self.assertRaises(IllegalStateTransitionError):
            fsm.transition("exp-1", LifecycleState.S15_CAPSULE_TEARDOWN, "illegal jump")

    def test_policy_blocks_untrusted_on_tier_s2_and_enforces_capsule_supremacy(self) -> None:
        policy = PolicyEngine(kvm_available=True)
        with self.assertRaises(PolicyViolationError):
            policy.authorize_operation(
                "static_extraction",
                InputRisk.UNTRUSTED,
                IsolationTier.TIER_S2_ROOTLESS_CONTAINER_BENIGN_ONLY,
            )
        # Known-benign allowed on Tier S2 with explicit stamp
        dec = policy.authorize_operation(
            "static_extraction",
            InputRisk.KNOWN_BENIGN,
            IsolationTier.TIER_S2_ROOTLESS_CONTAINER_BENIGN_ONLY,
        )
        self.assertIn("STATIC_SHARED_KERNEL_RISK", dec.stamps)

        # External AI requires explicit opt-in
        with self.assertRaises(PolicyViolationError):
            policy.authorize_ai(AIMode.EXTERNAL, external_opt_in_confirmed=False)

        eff, overrides = policy.enforce_capsule_supremacy(
            {
                "allow_egress": True,
                "isolation_tier": IsolationTier.TIER_S2_ROOTLESS_CONTAINER_BENIGN_ONLY.value,
                "auto_pull_remote_worker_image": True,
                "allow_host_loopback": True,
            }
        )
        self.assertFalse(eff["allow_egress"])
        self.assertEqual(eff["isolation_tier"], IsolationTier.TIER_S1_KVM_VM.value)
        self.assertFalse(eff["auto_pull_remote_worker_image"])
        self.assertEqual(len(overrides), 4)


if __name__ == "__main__":
    unittest.main()
