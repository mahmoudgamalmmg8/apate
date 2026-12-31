# Contributing to APATE

Thank you for your interest in contributing to **APATE**!

## Binding Project Invariants

All pull requests must preserve APATE's core invariants:

1. **VM-First Isolation:** Untrusted firmware extraction, capsule inspection, and dynamic rehosting run inside disposable hardened VMs. Never add `--privileged` containers, host `mount`, `9p`/`virtio-fs` host mounts, or QEMU SLIRP (`-netdev user`) egress.
2. **Host Non-Invasiveness:** Never run implicit `sudo`, mutate host packages/network/sysctl, or write outside bounded XDG / `--workspace` paths.
3. **Epistemic Rigor:** Keep evidence component-scoped with the canonical `EvidenceStatus` enum (`OBSERVED`, `CORROBORATED`, `CORRELATED`, `HEURISTIC`, `UNKNOWN`, `CONTRADICTED`). Never fabricate aggregate emulation percentages.
4. **Offline Deterministic Core:** Core analysis, emulation, triage, diffing, and capsules must pass 100% offline with `--ai-mode=off`.
5. **Licensing Hygiene:** Keep APATE core Apache-2.0 clean. Never commit proprietary vendor firmwares or GPL kernel/BusyBox binaries to git (keep them fetched locally on demand via `workers/kernels/fetch_kernels.sh`).

## Local Development & Testing

```bash
./install.sh --dev --skip-kernels
PYTHONPATH=src python3 -m unittest discover -s tests -t . -v
```
