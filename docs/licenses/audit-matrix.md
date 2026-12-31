# APATE Upstream License & Verification Audit Matrix (Phase 0 Track 0A)

*Last Updated:* 2026-12-31  
*Policy:* APATE core is **Apache-2.0**. Copyleft or mixed-license upstream tools are never redistributed inside APATE; they are built locally inside disposable worker VMs via recipes in `workers/`.

| Tool / Component | Canonical Repository | Verified License (SPDX) | Integration Mode | Track 0A Verification Notes |
|---|---|---|---|---|
| **APATE Core** | Local (`src/apate/`) | `Apache-2.0` | Native Python 3.12+ | Core orchestrator, schemas, CAS, FSM, TCB brokers |
| **Click** | `github.com/pallets/click` | `BSD-3-Clause` | Host Python dep | Installed locally (`8.5.0`) |
| **Rich** | `github.com/Textualize/rich` | `MIT` | Host Python dep | Installed locally (`13.9.4`) |
| **PyYAML** | `github.com/yaml/pyyaml` | `MIT` | Host Python dep | Installed locally (`6.0.2`) |
| **httpx** | `github.com/encode/httpx` | `BSD-3-Clause` | Host Python dep | Installed locally (`0.28.1`) |
| **Jinja2** | `github.com/pallets/jinja` | `BSD-3-Clause` | Host Python dep | Installed locally (`3.1.6`) |
| **psutil** | `github.com/giampaolo/psutil` | `BSD-3-Clause` | Host Python dep | Installed locally (`7.0.0`) |
| **platformdirs** | `github.com/tox-dev/platformdirs` | `MIT` | Host Python dep | Installed locally (`4.3.7`) |
| **QEMU** | `gitlab.com/qemu-project/qemu` | `GPL-2.0-only` (mixed) | Host distro package | Not yet installed on this host (`apate preflight` prints install command) |
| **gvproxy (`gvisor-tap-vsock`)** | `github.com/containers/gvisor-tap-vsock` | `Apache-2.0` | Preferred Network Broker | Verified Apache-2.0; pure-Python isolated socket broker included as zero-dep fallback |
| **passt** | `passt.top` | `GPL-2.0-or-later` | Optional Network Broker | Verified GPL-2.0+; secondary option |
| **Unblob** | `github.com/onekey-sec/unblob` | `MIT` (core) | Tier S1 Analysis VM recipe | Verified MIT core; external native extractors mixed GPL/LGPL inside VM |
| **Binwalk v3** | `github.com/ReFirmLabs/binwalk` | `MIT` | Tier S1 Analysis VM recipe | Verified MIT (Rust v3); host currently has legacy v2.4.3 |
| **Moria** | `github.com/nmatt0/moria` | `MIT` | Tier S1 Analysis VM recipe | Verified MIT (1st-party C++ sudo-less extractor) |
| **Mithril** | `github.com/nmatt0/mithril` | `MIT` | Tier S1 Analysis VM recipe | Verified MIT (SBOM/secret/CVE scanner) |
| **PENGUIN** | `github.com/rehosting/penguin` | `GPL-2.0` + MIT LL DFARS | Tier S1 Execution VM recipe | Primary v1 Level 4 Full-System backend (NDSS BAR 2025) |
| **FIRMENSTEIN + GuestWeave** | `github.com/Firmenstein/Firmenstein` | `Apache-2.0` | Tier S1 Execution VM recipe | Preferred v1 Level 2–3 User-Space backend (USENIX Security 2026) |
| **FIRMWELL** | `github.com/qc9c/FIRMWELL` | `GPL-3.0-only` | Optional user-space recipe | Verified GPL-3.0 (NDSS 2026); alternate multi-process user-space backend |
| **Greenhouse** | `github.com/sefcom/greenhouse` | BSD/mixed + `GPL-2.0` QEMU | Fallback recipe | Single-service fallback (USENIX Security 2023) |
| **Pandawan** | `github.com/BUseclab/Pandawan` | `MIT` repo (`GPL-2.0` PyPANDA) | Deferred post-v1 | Specialized `.ko` kernel-module backend |
| **Hoedur / MultiFuzz** | USENIX Security 2023/2024 | `AGPL-3.0` / `MIT OR Apache-2.0` | Reference only | MCU multi-stream fuzzing literature |

## Host Environment Check (2026-12-31)
- **OS:** Debian 13 (trixie) `x86_64`, Kernel `6.12.117+deb13-amd64`
- **Resources:** 15 GiB RAM (11 GiB available), 325 GiB free disk
- **`/dev/kvm`:** Accessible (`RW`) — Tier S1 KVM supported once `qemu-system-x86_64` is installed
- **`/dev/vhost-vsock`:** Not user-writable (`0660 root:root`) — confirms `virtio-serial-pci` Unix-socket transport as default
- **Missing Host OS Prerequisite:** `qemu-system-x86_64` (user-controlled via `sudo apt install qemu-system-x86 qemu-utils`; never auto-installed by APATE)
