---
name: phase-gate-audit
description: Independent verification checklist before advancing between APATE implementation phases.
---

# Phase Gate Audit SOP
1. Verify all unit, integration, and security tests pass (`pytest`) with zero lint errors (`ruff check`).
2. Confirm no Host TCB security invariants (zero host archive parsing, zero host loopback egress, Tier S1 enforcement) were weakened.
3. Update `docs/roadmap/current-phase.md` and `docs/traceability.md`.
