# APATE — Agent Constitution & Governance Index

**APATE** is an open-source (Apache-2.0 core), local-first, VM-isolated embedded Linux firmware experimentation, rehosting, and reproducibility framework.

## Authoritative Documentation
- Master Specification: `docs/architecture/master-spec.md` (single source of truth; v1.1-Gap-Patched)
- Live Phase Anchor: `docs/roadmap/current-phase.md`
- License & Upstream Audit Matrix: `docs/licenses/audit-matrix.md`
- Requirements & Security Traceability: `docs/traceability.md`
- Architecture Decision Records: `docs/adr/README.md`

## Binding Invariants
1. **VM-First Isolation:** Untrusted firmware extraction, untrusted capsule inspection, and dynamic rehosting MUST run inside disposable minimal hardened QEMU/KVM worker VMs (Tier S1). Never bypass with `--privileged` host containers, `9p`/`virtio-fs` host mounts, host `mount`, or host archive extraction.
2. **Host Non-Invasiveness:** Zero implicit `sudo`, zero host package/network/sysctl mutations, strictly bounded XDG directories.
3. **Minimal Host TCB Brokers:** Artifact Broker performs zero `execve`, zero host archive parsing, strict binary framing, SHA-256 verification, and ANSI/OSC PTY sanitization. Network Broker enforces default-deny WAN/LAN/metadata/host-loopback (`127.0.0.1`) isolation.
4. **Epistemic Rigor:** Enforce component-scoped W3C PROV-DM provenance with the canonical 6-value `EvidenceStatus` enum (`OBSERVED`, `CORROBORATED`, `CORRELATED`, `HEURISTIC`, `UNKNOWN`, `CONTRADICTED`). Static evidence never proves `PHYSICAL_HARDWARE_PROPERTY`. No arbitrary aggregate emulation percentages.
5. **Offline Deterministic Core:** Phases 1–10 MUST pass 100% offline with `--ai-mode=off`. Optional AI (Phase 11) is strictly advisory and probe-gated.
6. **Zero Fabrication:** Never invent commit SHAs, DOIs, licenses, or test passes. Run `ruff` and `pytest` and report real verbatim outputs.
