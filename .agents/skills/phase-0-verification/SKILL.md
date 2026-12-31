---
name: phase-0-verification
description: Track 0A upstream license/commit verification, host capability audit, and quantitative user-space bake-off checklist.
---

# Phase 0 Verification SOP
1. Inspect canonical repositories and raw SPDX licenses for all v1 tools and update `docs/licenses/audit-matrix.md`.
2. Verify host `/dev/kvm`, `/dev/vhost-vsock`, QEMU, RAM, and disk availability without modifying host OS packages.
3. Score candidate static extractors and user-space backends using the weighted rubric (license gate -> 8 GB KVM RAM compliance -> build reproducibility -> reachability).
