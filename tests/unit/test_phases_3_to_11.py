"""Phases 3-11 End-to-End Tests: Extraction, PROV-DM, Planning, Recovery, Fidelity, Capsules, AI, CLI."""

from __future__ import annotations

import io
import os
import struct
import tarfile
import tempfile
import unittest
from pathlib import Path

from click.testing import CliRunner

from apate.analysis.elf_inspector import inspect_elf_bytes
from apate.analysis.extractor import ExtractionOrchestrator
from apate.analysis.profiler import apply_researcher_override, evaluate_evidence_statuses
from apate.capsules.manager import CapsuleManager, CapsuleSecurityError
from apate.cli import main as cli_main
from apate.control.policy import PolicyEngine
from apate.evidence.cas import CASStore
from apate.evidence.db import ApateDatabase
from apate.execution.adapters import get_builtin_adapters
from apate.fidelity.probes import SecurityProbeRunner
from apate.fidelity.report import build_fidelity_report, render_html_report
from apate.models.domain import DetectorProvenance, EvidenceRecord, FirmwarePackage, utc_now_iso
from apate.models.enums import (
    AdequacyVerdict,
    ClaimScope,
    EvidenceStatus,
    InputRisk,
    Milestone,
    ObjectiveCategory,
    ObservationModality,
    ProbeOutcome,
    RedactionProfile,
)
from apate.planning.closure import build_experiment_scope, build_research_objective
from apate.planning.matcher import CapabilityMatcher, load_backend_registry
from apate.plugins.ai.advisor import (
    AIAdvisoryError,
    build_redacted_evidence_packet,
    parse_and_validate_proposal,
)
from apate.recovery.engine import (
    AdaptiveRecoveryEngine,
    load_failure_signatures,
    load_transformations,
)


def _make_fake_mips32le_elf(nvram_key: str = "lan_ipaddr") -> bytes:
    """Construct a minimal structurally valid MIPS32LE O32 ELF header + NVRAM string."""
    e_ident = b"\x7fELF\x01\x01\x01" + b"\x00" * 9
    # e_type=2 (EXEC), e_machine=8 (MIPS), e_version=1, e_entry=0x400000, e_phoff=0, e_shoff=0, e_flags=0
    rest = struct.pack("<HHIIIIIHHHHHH", 2, 8, 1, 0x400000, 0, 0, 0x1000, 52, 32, 0, 40, 0, 0)
    payload = f'nvram_get("{nvram_key}"); nvram_get("http_passwd");'.encode()
    return e_ident + rest + payload


def _make_sample_router_tar_gz() -> bytes:
    """Build a synthetic multi-component router rootfs tar.gz with ELF, init, httpd, & Wi-Fi blob."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        files = {
            "bin/busybox": _make_fake_mips32le_elf("lan_ipaddr"),
            "usr/sbin/httpd": _make_fake_mips32le_elf("http_passwd"),
            "sbin/init": b"#!/bin/sh\n/usr/sbin/httpd\n",
            "lib/firmware/rt2860.bin": b"\xaa\xbb\xcc\xdd" * 64,
        }
        for name, data in files.items():
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        # Include an adversarial symlink to confirm containment without host write
        sym = tarfile.TarInfo(name="etc/evil_link")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "../../../../etc/passwd"
        tf.addfile(sym)
    return buf.getvalue()


class TestPhases3To11EndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.db = ApateDatabase(self.root / "apate.sqlite3")
        self.cas = CASStore(self.root / "cas", self.db)
        self.policy = PolicyEngine(kvm_available=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_elf_inspector_and_encrypted_negative_control(self) -> None:
        elf = inspect_elf_bytes(_make_fake_mips32le_elf())
        self.assertIsNotNone(elf)
        assert elf is not None
        self.assertEqual(elf.isa, "mips32le_o32")
        self.assertEqual(elf.endianness, "le")

        # High-entropy encrypted image must halt cleanly at Level 1 (BLOCKED_ENCRYPTED)
        enc_bytes = os.urandom(64 * 1024)
        digest, size = self.cas.put_bytes(enc_bytes, "original_firmware")
        pkg = FirmwarePackage(
            package_id="pkg-enc",
            sha256=digest,
            size_bytes=size,
            original_filename="encrypted.bin",
            ingested_at=utc_now_iso(),
            cas_blob_ref=digest,
            input_risk=InputRisk.KNOWN_BENIGN,
        )
        orch = ExtractionOrchestrator(self.cas, self.policy)
        prof, _ = orch.analyze_package(pkg.to_dict(), allow_simulated_guest=True)
        self.assertEqual(prof.blocked_reason, "BLOCKED_ENCRYPTED")

    def test_prov_dm_component_scoping_and_parser_independence(self) -> None:
        detectors = {
            "det-pyelf": DetectorProvenance("det-pyelf", "pyelftools", "0.31", "img1", "lib.pyelf", "none"),
            "det-readelf": DetectorProvenance("det-readelf", "readelf", "2.42", "img1", "lib.bfd", "none"),
            "det-clone": DetectorProvenance("det-clone", "pyelf-wrap", "1.0", "img1", "lib.pyelf", "none"),
            "det-runtime": DetectorProvenance("det-runtime", "penguin-mon", "1.0", "img1", "qemu.mon", "none"),
        }
        # 1. Cross-component bootloader (arm) + userspace (mips) must NOT conflict or corroborate!
        r_uboot = EvidenceRecord(
            "ev-uboot", "comp-uboot", "target_isa", "arm",
            ClaimScope.DECLARED_EXECUTABLE_FORMAT, ObservationModality.STATIC_STRUCTURAL_DECLARATION,
            "raw@0x0..0x40", "det-pyelf", EvidenceStatus.OBSERVED,
        )
        # 2. Same byte span + different parser => CORRELATED (not CORROBORATED)
        r_fs1 = EvidenceRecord(
            "ev-fs1", "comp-rootfs", "target_isa", "mips32le_o32",
            ClaimScope.DECLARED_EXECUTABLE_FORMAT, ObservationModality.STATIC_STRUCTURAL_DECLARATION,
            "comp-rootfs:/bin/busybox@0x00..0x34", "det-pyelf", EvidenceStatus.OBSERVED,
        )
        r_fs2_same_span = EvidenceRecord(
            "ev-fs2", "comp-rootfs", "target_isa", "mips32le_o32",
            ClaimScope.DECLARED_EXECUTABLE_FORMAT, ObservationModality.STATIC_STRUCTURAL_DECLARATION,
            "comp-rootfs:/bin/busybox@0x00..0x34", "det-readelf", EvidenceStatus.OBSERVED,
        )
        evaluated = evaluate_evidence_statuses([r_uboot, r_fs1, r_fs2_same_span], detectors)
        by_id = {e.evidence_id: e for e in evaluated}
        self.assertEqual(by_id["ev-uboot"].evidence_status, EvidenceStatus.OBSERVED)
        self.assertEqual(by_id["ev-fs1"].evidence_status, EvidenceStatus.CORRELATED)
        self.assertEqual(by_id["ev-fs2"].evidence_status, EvidenceStatus.CORRELATED)

        # 3. Adding independent runtime modality on SAME component upgrades to CORROBORATED
        r_fs3_runtime = EvidenceRecord(
            "ev-fs3", "comp-rootfs", "target_isa", "mips32le_o32",
            ClaimScope.OBSERVED_EMULATED_BEHAVIOR, ObservationModality.RUNTIME_EMULATED_OBSERVATION,
            "comp-rootfs:/usr/sbin/httpd(execve)", "det-runtime", EvidenceStatus.OBSERVED,
        )
        eval2 = evaluate_evidence_statuses([r_uboot, r_fs1, r_fs2_same_span, r_fs3_runtime], detectors)
        by_id2 = {e.evidence_id: e for e in eval2}
        self.assertEqual(by_id2["ev-fs3"].evidence_status, EvidenceStatus.CORROBORATED)

        # 4. Conflicting ISA within the SAME component produces CONTRADICTED
        r_conflict = EvidenceRecord(
            "ev-bad", "comp-rootfs", "target_isa", "armle_hf",
            ClaimScope.DECLARED_EXECUTABLE_FORMAT, ObservationModality.STATIC_STRUCTURAL_DECLARATION,
            "comp-rootfs:/bin/weird", "det-readelf", EvidenceStatus.OBSERVED,
        )
        eval3 = evaluate_evidence_statuses([r_fs1, r_conflict], detectors)
        self.assertTrue(all(e.evidence_status == EvidenceStatus.CONTRADICTED for e in eval3))

    def test_planning_hard_constraints_and_single_delta_recovery(self) -> None:
        tar_bytes = _make_sample_router_tar_gz()
        digest, size = self.cas.put_bytes(tar_bytes, "original_firmware")
        pkg = FirmwarePackage(
            package_id="pkg-router",
            sha256=digest,
            size_bytes=size,
            original_filename="router_v2.tar.gz",
            ingested_at=utc_now_iso(),
            cas_blob_ref=digest,
            input_risk=InputRisk.KNOWN_BENIGN,
        )
        orch = ExtractionOrchestrator(self.cas, self.policy)
        prof, _ = orch.analyze_package(pkg.to_dict(), allow_simulated_guest=True)
        prof_dict = prof.to_dict()
        # Verify multi-component decomposition discovered rootfs + Wi-Fi blob + symlink warning
        roles = {c["role"] for c in prof_dict["components"]}
        self.assertIn("LINUX_USERSPACE", roles)
        self.assertIn("WIRELESS_RADIO_FW", roles)

        matcher = CapabilityMatcher(load_backend_registry(), self.policy)

        # Hard constraint: KERNEL_MODULE must cleanly reject all v1 backends
        ko_obj = build_research_objective(ObjectiveCategory.KERNEL_MODULE)
        ko_scope = build_experiment_scope(prof_dict, ko_obj)
        ko_plan = matcher.match_and_plan(pkg.to_dict(), prof_dict, ko_scope)
        self.assertIsNone(ko_plan.selected_backend_id)

        # WEB_AUTH selects PENGUIN (Level 4)
        web_obj = build_research_objective(ObjectiveCategory.WEB_AUTH)
        web_scope = build_experiment_scope(prof_dict, web_obj)
        web_plan = matcher.match_and_plan(pkg.to_dict(), prof_dict, web_scope)
        self.assertEqual(web_plan.selected_backend_id, "penguin")

        # NETWORK_SERVICE progressive fidelity selects FIRMENSTEIN (Level 2-3 user-space)
        net_obj = build_research_objective(ObjectiveCategory.NETWORK_SERVICE)
        net_scope = build_experiment_scope(prof_dict, net_obj)
        net_plan = matcher.match_and_plan(pkg.to_dict(), prof_dict, net_scope)
        self.assertEqual(net_plan.selected_backend_id, "firmenstein")

        # Single-delta recovery resolves chained faults strictly 1 delta per iteration!
        web_plan.base_config["nvram"] = {}  # Force missing NVRAM key fault
        adapter = get_builtin_adapters()["penguin"]
        engine = AdaptiveRecoveryEngine(
            signatures=load_failure_signatures(),
            transformations=load_transformations(),
            max_retries=5,
        )
        rec = engine.run_with_recovery(
            experiment_id="exp-rec-1",
            initial_plan=web_plan,
            adapter=adapter,
            cas=self.cas,
            runtime_dir=self.root / "rt",
            allow_simulated_execution=True,
            simulated_faults=[
                {"type": "missing_mtd"},
                {"type": "missing_nic"},
                {"type": "missing_nvram_key", "key": "lan_ipaddr"},
            ],
        )
        self.assertTrue(rec.reached_m6)
        self.assertEqual(len(rec.attempts), 4)  # Baseline + 3 single-delta retries
        self.assertEqual(
            [t.tx_id for t in rec.final_plan.applied_transformations],
            [
                "tx.linux.dev.mtd_pseudofile",
                "tx.linux.net.synthesize_nic",
                "tx.linux.nvram.defaults_overlay",
            ],
        )

        # Unresolvable hardware crypto halts immediately without futile retries
        rec_hw = engine.run_with_recovery(
            experiment_id="exp-hw-1",
            initial_plan=web_plan,
            adapter=adapter,
            cas=self.cas,
            runtime_dir=self.root / "rt2",
            allow_simulated_execution=True,
            simulated_faults=[{"type": "unresolvable_hardware_crypto"}],
        )
        self.assertFalse(rec_hw.reached_m6)
        self.assertIn("UNRESOLVABLE_HARDWARE", rec_hw.stop_reason)

        # Fidelity probes: normal sensitivity -> SENSITIVE_CAVEAT -> ADEQUATE_WITH_CAVEATS
        runner = SecurityProbeRunner()
        probes = runner.run_for_experiment(rec.final_plan, rec.attempts[-1])
        self.assertTrue(any(p.outcome == ProbeOutcome.SENSITIVE_CAVEAT for p in probes))
        rep = build_fidelity_report("exp-rec-1", prof_dict, rec.final_plan, rec.attempts, probes)
        self.assertEqual(rep.adequacy_verdict, AdequacyVerdict.ADEQUATE_WITH_CAVEATS)
        html_doc = render_html_report(rep.to_dict())
        self.assertIn("ADEQUATE_WITH_CAVEATS", html_doc)

        # Distortion trap: blank NVRAM password accepts invalid creds -> DISTORTED -> INADEQUATE
        distorted_probes = runner.run_for_experiment(
            rec.final_plan,
            rec.attempts[-1],
            simulated_behavior={"accepts_invalid_creds": True},
        )
        self.assertTrue(any(p.outcome == ProbeOutcome.DISTORTED for p in distorted_probes))
        rep_dist = build_fidelity_report(
            "exp-dist", prof_dict, rec.final_plan, rec.attempts, distorted_probes
        )
        self.assertEqual(rep_dist.adequacy_verdict, AdequacyVerdict.INADEQUATE)

        # Researcher override appends record & flags manual_override_used
        updated_prof = apply_researcher_override(
            prof_dict, "comp-rootfs-01", "target_isa", "mips32le_o32", "Verified on datasheet"
        )
        self.assertTrue(updated_prof["manual_override_used"])

        # Phase 10: Capsule export, STRICT_PUBLIC redaction, zero-trust inspect, BYOF replay
        cap_mgr = CapsuleManager(self.cas, self.policy)
        cap_path = self.root / "exp.capsule.tar.gz"
        cap = cap_mgr.export_capsule(
            output_path=cap_path,
            package=pkg.to_dict(),
            profile=updated_prof,
            plan=rec.final_plan.to_dict(),
            attempts=[a.to_dict() for a in rec.attempts],
            probe_results=[p.to_dict() for p in probes],
            fidelity_report=rep.to_dict(),
            redaction_profile=RedactionProfile.STRICT_PUBLIC,
            embed_redistributable_firmware=False,
        )
        self.assertIsNone(cap.embedded_firmware_ref)
        inspected = cap_mgr.inspect_capsule_zero_trust(cap_path)
        self.assertTrue(inspected["valid"])

        # BYOF replay rejects wrong firmware hash and accepts matching firmware file
        wrong_fw = self.root / "wrong.bin"
        wrong_fw.write_bytes(b"not the right firmware")
        with self.assertRaises(CapsuleSecurityError):
            cap_mgr.prepare_replay(cap_path, local_firmware_path=wrong_fw)

        right_fw = self.root / "right.tar.gz"
        right_fw.write_bytes(tar_bytes)
        replay = cap_mgr.prepare_replay(cap_path, local_firmware_path=right_fw)
        self.assertEqual(len(replay["capsule"]["replay_provenance"]), 1)

        # Adversarial capsule with symlink rejected cleanly
        evil_cap = self.root / "evil.tar.gz"
        with tarfile.open(evil_cap, "w:gz") as tf:
            s = tarfile.TarInfo(name="evil_link")
            s.type = tarfile.SYMTYPE
            s.linkname = "/etc/passwd"
            tf.addfile(s)
        with self.assertRaises(CapsuleSecurityError):
            cap_mgr.inspect_capsule_zero_trust(evil_cap)

    def test_phase11_optional_ai_redaction_and_heuristic_gating(self) -> None:
        packet = build_redacted_evidence_packet(
            profile_summary={"components": [{"component_id": "c1", "role": "LINUX_USERSPACE", "target_isa": "mips32le"}]},
            failed_attempt={
                "exit_status": "FAILED",
                "telemetry_events": [{"message": "http_passwd=supersecret123"}],
            },
            available_tx_ids=["tx.linux.nvram.defaults_overlay"],
        )
        self.assertNotIn("supersecret123", str(packet))

        prop = parse_and_validate_proposal(
            {
                "candidate_tx_id": "tx.linux.nvram.defaults_overlay",
                "overlay_delta": {"nvram": {"lan_ipaddr": "192.168.1.1"}},
                "rationale": "Missing NVRAM key detected",
            },
            allowed_tx_ids={"tx.linux.nvram.defaults_overlay"},
        )
        self.assertEqual(prop.evidence_status, EvidenceStatus.HEURISTIC)
        self.assertEqual(prop.source, "ai_proposal")

        # AI attempting shell command injection or unauthorized tx rejected
        with self.assertRaises(AIAdvisoryError):
            parse_and_validate_proposal(
                {"candidate_tx_id": "tx.linux.nvram.defaults_overlay", "overlay_delta": {"shell_command": "rm -rf /"}},
                allowed_tx_ids={"tx.linux.nvram.defaults_overlay"},
            )

    def test_recovery_blocks_forbidden_transformation_and_rolls_back_on_no_progress(self) -> None:
        from apate.models.domain import FailureSignature

        tar_bytes = _make_sample_router_tar_gz()
        digest, size = self.cas.put_bytes(tar_bytes, "original_firmware")
        pkg = FirmwarePackage(
            package_id="pkg-fb",
            sha256=digest,
            size_bytes=size,
            original_filename="router_fb.tar.gz",
            ingested_at=utc_now_iso(),
            cas_blob_ref=digest,
            input_risk=InputRisk.KNOWN_BENIGN,
        )
        orch = ExtractionOrchestrator(self.cas, self.policy)
        prof, _ = orch.analyze_package(pkg.to_dict(), allow_simulated_guest=True)
        matcher = CapabilityMatcher(load_backend_registry(), self.policy)
        web_obj = build_research_objective(ObjectiveCategory.WEB_AUTH)
        web_plan = matcher.match_and_plan(
            pkg.to_dict(), prof.to_dict(), build_experiment_scope(prof.to_dict(), web_obj)
        )
        web_plan.base_config["nvram"] = {}

        # 1. Signature proposing tx.linux.auth.disable_check MUST be blocked for WEB_AUTH
        bad_sig = FailureSignature(
            sig_id="FS_TEST_FORBIDDEN",
            version="1.0.0",
            milestone_scope=Milestone.M6_TARGET_SERVICE_ALIVE,
            telemetry_match_rule="nvram_get",
            root_cause_class="TEST_AUTH",
            candidate_tx_ids=["tx.linux.auth.disable_check"],
        )
        eng_fb = AdaptiveRecoveryEngine([bad_sig], load_transformations(), max_retries=3)
        res_fb = eng_fb.run_with_recovery(
            experiment_id="exp-fb",
            initial_plan=web_plan,
            adapter=get_builtin_adapters()["penguin"],
            cas=self.cas,
            runtime_dir=self.root / "rt_fb",
            allow_simulated_execution=True,
            simulated_faults=[{"type": "missing_nvram_key", "key": "lan_ipaddr"}],
        )
        self.assertFalse(res_fb.reached_m6)
        self.assertIn("tx.linux.auth.disable_check", res_fb.blocked_forbidden_tx_ids)
        self.assertIn("FORBIDDEN_TRANSFORMATION_BLOCKED", res_fb.stop_reason)

        # 2. Wrong delta that does not advance milestone MUST roll back cleanly
        wrong_sig = FailureSignature(
            sig_id="FS_TEST_ROLLBACK",
            version="1.0.0",
            milestone_scope=Milestone.M6_TARGET_SERVICE_ALIVE,
            telemetry_match_rule="nvram_get",
            root_cause_class="TEST_WRONG_DELTA",
            candidate_tx_ids=["tx.linux.dev.mtd_pseudofile"],
        )
        eng_rb = AdaptiveRecoveryEngine([wrong_sig], load_transformations(), max_retries=2)
        res_rb = eng_rb.run_with_recovery(
            experiment_id="exp-rb",
            initial_plan=web_plan,
            adapter=get_builtin_adapters()["penguin"],
            cas=self.cas,
            runtime_dir=self.root / "rt_rb",
            allow_simulated_execution=True,
            simulated_faults=[{"type": "missing_nvram_key", "key": "lan_ipaddr"}],
        )
        self.assertFalse(res_rb.reached_m6)
        self.assertTrue(any(a.rollback_performed for a in res_rb.attempts))
        self.assertIn("tx.linux.dev.mtd_pseudofile", res_rb.rejected_tx_ids)
        self.assertEqual(len(res_rb.final_plan.applied_transformations), 0)

    def test_cli_quickstart_and_doctor_end_to_end(self) -> None:
        fw_file = self.root / "openwrt_sample.tar.gz"
        fw_file.write_bytes(_make_sample_router_tar_gz())
        ws_dir = self.root / "cli_ws"
        runner = CliRunner()

        r0 = runner.invoke(cli_main, ["--workspace", str(ws_dir), "preflight", "--json-out"])
        self.assertEqual(r0.exit_code, 0, r0.output)

        r1 = runner.invoke(
            cli_main,
            [
                "--workspace",
                str(ws_dir),
                "quickstart",
                str(fw_file),
                "--objective",
                "WEB_AUTH",
                "--risk",
                "known-benign",
                "--simulate",
            ],
        )
        self.assertEqual(r1.exit_code, 0, r1.output)
        self.assertIn("ADEQUATE_WITH_CAVEATS", r1.output)

        r2 = runner.invoke(cli_main, ["--workspace", str(ws_dir), "doctor", "--verify-cas"])
        self.assertEqual(r2.exit_code, 0, r2.output)
        self.assertIn("CAS Ledger Verified", r2.output)


if __name__ == "__main__":
    unittest.main()
