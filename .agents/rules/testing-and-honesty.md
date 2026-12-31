---
trigger: model_decision
description: Apply when writing tests, running benchmarks, updating traceability, or finalizing a phase.
---

# Testing & Epistemic Honesty Rules

- Run `ruff check` and `pytest` before closing any phase; report real verbatim counts and any host prerequisites not installed (e.g. `qemu-system-x86_64`).
- Never silently weaken a security or provenance test to force a pass.
- Update `docs/roadmap/current-phase.md` and `docs/traceability.md` as phases complete.
