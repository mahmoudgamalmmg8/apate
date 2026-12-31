# Architecture Decision Records (ADRs)

All core architectural decisions ADR-001 through ADR-013 are canonically defined in `docs/architecture/master-spec.md` Section 24.

## Addendum ADRs (v1.1 Gap-Resolution Pass)
- **ADR-014 (Unprivileged `virtio-serial` Default Broker Transport):** Because stock Linux kernels restrict `/dev/vhost-vsock` to `root:root 0660`, APATE defaults to `virtio-serial-pci` over per-VM Unix sockets in `$XDG_RUNTIME_DIR/apate/`, keeping `vhost-vsock-pci` as an opt-in transport when user-accessible.
- **ADR-015 (Offline-Resilient Core Dependencies):** Core orchestrator uses `Click` + `Rich` + `PyYAML` + `httpx` + `Jinja2` + `psutil` + `platformdirs` with strict typed Python 3.12+ dataclasses and built-in JSON Schema Draft 2020-12 export, eliminating heavy binary runtime deps and enabling 100% offline installation on Debian/Linux hosts.
- **ADR-016 (User-Space Backend Selection — FIRMENSTEIN Primary):** Based on Phase 0 Track 0A license verification, `FIRMENSTEIN` (`Apache-2.0`) is selected as the primary v1 Level 2–3 user-space backend adapter (with `FIRMWELL` GPL-3.0 and `Greenhouse` supported as optional local worker recipes).
