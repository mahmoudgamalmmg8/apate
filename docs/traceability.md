# APATE Requirements & Security Traceability Matrix

| Requirement / Control | Phase / Suite | Module(s) | Verification Test(s) |
|---|---|---|---|
| **FR-01** Immutable Intake & CAS | Phase 1 | `src/apate/evidence/cas.py`, `src/apate/evidence/db.py` | `tests/unit/test_phase1_core.py` |
| **FR-02** VM-Isolated Extraction & Unpackers (SquashFS/UBI/UBIFS/JFFS2/CPIO/FIT) | Phase 3 + Analyst | `src/apate/analysis/extractor.py`, `src/apate/guest/analysis_agent.py`, `src/apate/guest/fs_unpackers.py`, `src/apate/guest/sqfs_lzma.py`, `src/apate/guest/ubi_extract.py` | `tests/unit/test_phases_3_to_11.py`, `tests/unit/test_analyst_features.py` |
| **FR-03** Multi-Component PROV-DM Profiling | Phase 4 | `src/apate/analysis/profiler.py`, `src/apate/analysis/elf_inspector.py` | `tests/unit/test_phases_3_to_11.py` |
| **FR-04** Execution Dependency Closure | Phase 7 | `src/apate/planning/closure.py` | `tests/unit/test_phases_3_to_11.py` |
| **FR-05** Capability-Based Backend Matching | Phase 7 | `src/apate/planning/matcher.py`, `kb/general/backends/` | `tests/unit/test_phases_3_to_11.py` |
| **FR-06** Single-Delta Recovery & Checkpoints | Phase 8 | `src/apate/recovery/engine.py`, `kb/general/signatures/`, `kb/general/transformations/` | `tests/unit/test_phases_3_to_11.py` |
| **FR-07** Full-System Emulation, Zero-SLIRP Port Bridge + PCAP, GDB & QMP Snapshots | Phase 5 + Analyst | `src/apate/execution/full_system.py`, `src/apate/execution/analyst_bridge.py`, `src/apate/brokers/network_broker.py` | `tests/security/test_security_controls.py`, `tests/unit/test_analyst_features.py` |
| **FR-08** Tier 1/3 Probes & 5-Axis Fidelity Report | Phase 9 | `src/apate/fidelity/probes.py`, `src/apate/fidelity/report.py` | `tests/unit/test_phase1_core.py`, `tests/unit/test_phases_3_to_11.py` |
| **FR-09** Zero-Trust RO-Crate Capsules + Verifiable Replay Scripts | Phase 10 + Analyst | `src/apate/capsules/manager.py` | `tests/unit/test_phase1_core.py`, `tests/unit/test_analyst_features.py` |
| **FR-10** Offline Deterministic Core & Optional AI | Phase 11 | `src/apate/plugins/ai/advisor.py` | `tests/unit/test_phases_3_to_11.py` |
| **FR-11** Security Triage (`checksec`, Creds/Keys, Web Routes, CycloneDX SBOM, Offline CVE DB) | Analyst Suite | `src/apate/analysis/triage.py` | `tests/unit/test_analyst_features.py` |
| **FR-12** Firmware Version Diffing (Structural, ELF Hardening, SBOM & Behavioral) | Analyst Suite | `src/apate/analysis/diff.py` | `tests/unit/test_analyst_features.py` |
| **FR-13** Fault-Driven NVRAM Stubbing, Missing Dependency Radar & Runtime Sentinel | Analyst Suite | `src/apate/execution/nvram_sentinel.py` | `tests/unit/test_analyst_features.py` |
| **NFR-01** Host Non-Invasiveness (`preflight`/`purge`) | Phase 1–2 | `src/apate/control/workspace.py`, `src/apate/cli.py` | `tests/security/test_security_controls.py`, `tests/unit/test_phases_3_to_11.py` |
| **NFR-02 / SEC-01..13** 13 Adversarial Security Controls & Live KVM QMP PCI Audit | Phase 2 | `src/apate/brokers/`, `src/apate/execution/vm_provider.py`, `src/apate/control/policy.py` | `tests/security/test_security_controls.py` |
