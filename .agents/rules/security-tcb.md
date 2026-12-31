---
trigger: glob
globs:
  - "src/apate/execution/**"
  - "src/apate/brokers/**"
  - "workers/**"
  - "tests/security/**"
---

# Security & Host TCB Rules

- Launch QEMU workers with `-nodefaults -nographic -display none -sandbox on`. Never attach USB, VGA, audio, clipboard, `9p`, or `virtio-fs`.
- Default Broker transport is unprivileged `virtio-serial-pci` over `$XDG_RUNTIME_DIR` Unix sockets (`vhost-vsock-pci` optional when `/dev/vhost-vsock` is user RW).
- Artifact Broker (`src/apate/brokers/artifact_broker.py`) MUST NOT call `subprocess`, `tarfile`, `zipfile`, `mount`, or construct host paths from guest strings. Enforce strict `[magic|type|len|sha256|payload]` framing, byte caps, and JSON nesting caps.
- Sanitize all guest PTY output against ANSI/OSC escape-sequence injection.
- Network Broker MUST block WAN, host LAN, `169.254.169.254`, and host `127.0.0.1` egress by default; only explicit host-initiated unidirectional `127.0.0.1` forwarding is permitted.
- Tier S2 rootless containers are strictly forbidden for `UNTRUSTED` firmware or untrusted capsules.
