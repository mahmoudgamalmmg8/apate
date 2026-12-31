---
trigger: glob
globs:
  - "src/apate/models/**"
  - "src/apate/analysis/**"
  - "src/apate/planning/**"
  - "src/apate/fidelity/**"
---

# Models, Provenance & Fidelity Rules

- Use ONLY the canonical 6-value `EvidenceStatus` enum: `OBSERVED`, `CORROBORATED`, `CORRELATED`, `HEURISTIC`, `UNKNOWN`, `CONTRADICTED`.
- Enforce strict component scoping: evidence on `comp-A` never corroborates `comp-B` ISA.
- Track `artifact_lineage` separately from `claim_derivation_parents`; shared `parser_library` or `signature_db_id` caps agreement at `CORRELATED`.
- Static modalities never yield `OBSERVED` or `CORROBORATED` for `PHYSICAL_HARDWARE_PROPERTY`.
- Fidelity Reports MUST emit the 5 orthogonal axes and deterministic `AdequacyVerdict`—aggregate emulation percentages are schema-forbidden.
