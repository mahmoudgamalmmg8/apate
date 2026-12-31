# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **APATE** (such as a sandbox escape, host TCB broker bypass, path traversal in an unpacker/capsule inspector, or network isolation bypass):

1. **Do not** open a public GitHub issue with exploit details.
2. Use GitHub's **Private Vulnerability Reporting** ("Report a vulnerability" under the Security tab) or contact the repository maintainers privately.
3. Include a minimal reproduction case, affected component(s), and impact description.

## Security Boundaries

- **Untrusted Firmware (`--risk untrusted`):** Enforces Tier S1 QEMU/KVM isolation and rejects rootless containers or in-process host simulation.
- **Zero-Trust Capsule Inspection (`apate capsule inspect`):** Strictly non-executing, validates SHA-256 manifests, rejects symlinks/device nodes/traversal/bombs, and enforces local host policy supremacy over imported capsule flags.
- **Default-Deny Egress:** Guest VMs run with `-nic none`; host-to-guest port forwarding (`--expose`) uses a strictly unidirectional `127.0.0.1` `virtio-serial` bridge without QEMU SLIRP.
