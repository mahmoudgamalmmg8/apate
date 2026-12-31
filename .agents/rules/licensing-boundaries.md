---
trigger: glob
globs:
  - "pyproject.toml"
  - "workers/**"
  - "docs/licenses/**"
---

# Licensing & Distribution Boundary Rules

- APATE core orchestrator is licensed under Apache-2.0.
- Do not vendor or bundle GPL/AGPL binaries inside the APATE package; invoke copyleft tools exclusively via user-executed local build recipes in `workers/`.
- Record every runtime/worker upstream dependency and its verified SPDX license in `docs/licenses/audit-matrix.md`.
