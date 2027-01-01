<div align="center">

<img src="docs/assets/apate-banner.png" alt="APATE — Sandboxed Firmware Analyzer & Emulator" width="820" />

<br/>

**Drop in a router or IoT firmware file. Unpack it, boot it in an isolated Linux VM, and audit it — in one command.**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB.svg)](pyproject.toml)
[![Architectures](https://img.shields.io/badge/Arch-MIPS%20%7C%20MIPSEL%20%7C%20ARM32%20%7C%20ARM64-brightgreen.svg)](#supported-architectures--formats)
[![Host Safe](https://img.shields.io/badge/Host-Zero%20sudo%20%7C%20No%20SLIRP-success.svg)](#built-for-safety)

</div>

---

## Why APATE?

If you've ever tried to analyze router or IP camera firmware, you probably know how the afternoon goes: you download a `.bin` file to look for bugs, and three hours later you're still fighting broken `unsquashfs` builds, weird vendor headers, missing BusyBox binaries, or a QEMU command that freezes with no output.

I built **APATE** to fix that day-to-day friction. Pass it a firmware file, and it handles unpacking, architecture detection, full-system Linux VM booting, security triage, debugging setup, and clean reporting — all inside a locked-down sandbox with zero `sudo` and no internet access for the guest.

```bash
./apate router.bin
```

```text
Step 1/5 Ingest: pkg-01a2... (sha256:c3e279b9eff6... | 8,720,495 B)
Step 2/5 Discovered Components (4): OS_KERNEL (Linux 4.1.16), LINUX_USERSPACE (mips32be_o32, 1264 files)
Step 3/5 Plan: Target=comp-rootfs-sqfs-01 | Backend=penguin
Step 4/5 Emulate (FULL-SYSTEM LINUX VM): Booting qemu-system-mips...
  [APATE-M3] ROOTFS_MOUNTED (Linux 4.1.17+ mips GNU/Linux)
  [APATE-M4] INIT_RUNNING (uid=0)
  [APATE-M5] NETWORK_READY (lo=127.0.0.1 eth0=192.168.1.1)
  [APATE-M6] TARGET_SERVICE_ALIVE (/usr/sbin/uhttpd pid=73)
  [APATE-M7] LIVE_HTTP_OK (http://127.0.0.1:80 responded)
Step 5/5 Report: Verdict=ADEQUATE_WITH_CAVEATS -> reports/router_auto_report.html
```

---

## What It Can Do

- **One-Command Auto Mode** — Pass any `.bin`, `.zip`, `.img`, `.trx`, `.tgz`, or `.tar.gz` firmware directly to `./apate <file>`.
- **Real Full-System Emulation** — Boots embedded Linux firmwares across **MIPS32BE, MIPS32LE, ARM32, and ARM64 (`aarch64`)**, launches detected web servers (`uhttpd`, `httpd`, `lighttpd`, `mini_httpd`, `boa`, `goahead`), and drops you into an interactive root shell (`--shell`) that exits cleanly with `exit` or `Ctrl-D`.
- **Handles Real Vendor Formats** — Pure-Python unpackers for SquashFS (including TP-Link's non-standard 5-byte LZMA1), NAND UBI, **UBIFS**, **JFFS2**, **CPIO**, nested ZIP/Sercomm containers, and optional user `--decryptor` plugins. Encrypted images are detected and halted cleanly instead of faked.
- **Built-In Security Triage (`--triage`) & Dynamic Reachability-Aware CVE Analysis (`--dynamic-cve`)** — Audits ELF hardening (`checksec`: NX, PIE, Canary, RELRO, RPATH, dangerous C sinks) ranked by internet-facing binaries first, checks `/etc/passwd` & `/etc/shadow`, flags leaked private keys & hardcoded credentials, maps web routes to command-execution sinks, exports a **CycloneDX 1.5 SBOM**, and correlates offline CVE candidates (synced locally from **Debian Security Tracker + CISA KEV** via `./apate cve sync`) against live in-VM `/proc` PIDs, listening ports, and loaded `.so` libraries to separate actively exposed CVEs from dormant files on disk.
- **Runtime Watchdog (`--watch-sinks`)** — Monitors running web services inside the VM for unexpected child shells, sensitive file access, or blocked outbound socket attempts.
- **Local Web Bridge + Proxy Integration + Auto-PCAP (`--expose 18080:80`, `--proxy burp`)** — Reach the emulated web UI on a fixed or ephemeral `127.0.0.1` port over a multi-channel zero-SLIRP `virtio-serial` bridge (no guest internet), route directly through **Burp Suite / Caido / ZAP / mitmproxy**, and automatically save a Wireshark `.pcap` capture.
- **One-Flag GDB & Instant Snapshots** — `--gdb 1234` opens a localhost QEMU GDB stub and writes a ready-to-use `attach_gdb.gdb` script; `--snapshot` saves a post-boot QCOW2 + QMP snapshot (`apate_ready`) so you can reset back to a running state in milliseconds.
- **Firmware Version Diffing (`apate diff`)** — Compare an old and new firmware version to spot changed files, modified ELF hardening/sinks, new web endpoints, SBOM upgrades, and behavioral boot differences.
- **Honest Reports & Shareable Proof Bundles** — Clear HTML + JSON reports with no fake aggregate scores, plus zero-trust RO-Crate capsules (`--export-capsule --verify-script`) that let teammates or vendors verify your findings using their own copy of the firmware (never redistributing copyrighted vendor binaries).

---

## Quick Start

### 1. Clone and install

```bash
git clone https://github.com/mahmoudgamalmmg8/apate.git
cd apate

# Sets up .venv, installs requirements.txt, checks host tools, and fetches local generic kernels
./install.sh
```

Need the OS packages too (`qemu-system-*`, `squashfs-tools`, `e2fsprogs`, `curl`)?
```bash
./install.sh --with-system-deps
```

Or install Python packages manually with `pip`:
```bash
pip install -r requirements.txt
pip install -e .
./apate setup --kernels
```

### 2. Check that everything is ready

```bash
./apate setup --check-only
./apate preflight
```

### 3. Analyze & emulate a firmware

```bash
./apate path/to/firmware.bin
```

HTML and JSON reports are saved automatically to `reports/`.

---

## Common Workflows

```bash
# Boot a firmware and drop into a live interactive shell inside the VM
./apate router.bin --shell

# Sync the local offline CVE DB (Debian Security Tracker + CISA KEV) once, then run Dynamic CVE Analysis
./apate cve sync
./apate cve info
./apate router.bin --dynamic-cve

# Run static security triage (checksec, secrets, web routes, CycloneDX SBOM)
./apate triage router.bin
./apate triage router.bin --cve-db ~/.local/share/apate/cve_db.sqlite3 --redact

# Full analyst stack in one run (with fixed port bridge + Burp Suite proxy integration)
./apate router.bin \
  --triage \
  --watch-sinks \
  --expose 18080:80 \
  --proxy burp \
  --gdb 1234 \
  --snapshot \
  --export-capsule \
  --verify-script check_bug.py

# Compare two firmware versions (1-day / patch analysis)
./apate diff firmware_v1.bin firmware_v2.bin
./apate diff firmware_v1.bin firmware_v2.bin --behavioral

# Inspect and replay a shared verification capsule (BYOF — bring your own firmware)
./apate capsule inspect reports/router_auto.capsule.tar.gz
./apate capsule replay reports/router_auto.capsule.tar.gz --firmware router.bin

# Manage saved post-boot VM snapshots
./apate snapshot list

# Use your own vendor decryptor plugin (kept outside APATE core)
./apate encrypted_fw.bin --decryptor my_decryptor.py

# Strict Tier S1 KVM isolation mode for unknown/untrusted binaries
./apate auto unknown.bin --risk untrusted
```

---

## Supported Architectures & Formats

| Category | Supported |
|---|---|
| **CPU Architectures** | `mips32be_o32`, `mips32le_o32`, `armle` / `armle_hf` / `armle_sf`, `aarch64_le` (ARM64) |
| **Containers & Headers** | Raw flash `.bin`, 2-layer vendor `.zip` / Sercomm, TP-Link v1, U-Boot `uImage`, `.trx`, `.img`, `.tar` / `.tgz`, FIT `.itb` detection |
| **Filesystems** | SquashFS v4 (gzip/xz/lzma/zstd + vendor 5-byte LZMA1), NAND UBI + SquashFS, NAND UBI + **UBIFS**, **JFFS2**, **CPIO**, `tar.gz`, ext2/ext4 detection |

### Stress-Tested Corpus
Tested end-to-end against **20 real-world firmwares** across TP-Link, NETGEAR, Ubiquiti, Linksys, D-Link, OpenWrt, OpenIPC, and Thingino:
- **18/18 unencrypted firmwares** booted into live full-system Linux VMs with triage, runtime sentinel, GDB, zero-SLIRP bridge + PCAP, QCOW2 snapshots, and capsule inspect/replay passing.
- **2/2 encrypted D-Link firmwares** halted cleanly at Level 1 as `BLOCKED_ENCRYPTED` without crashing or fabricating results.

---

## How APATE Fits in the Ecosystem

APATE doesn't try to replace deep reverse-engineering tools like Ghidra or massive plugin libraries like EMBA. It's meant to be the fast, safe, zero-`sudo` workbench that gets you from a raw `.bin` to a booted VM, triage report, patch diff, debugger, and reproducible proof in one command:

| Tool | Best At |
|---|---|
| **APATE** | Fast all-in-one sandboxed CLI: unpacking + 4-arch full-system VM + triage/SBOM + diff + GDB + snapshots + BYOF capsules, zero `sudo` |
| **EMBA** | Deepest pre-built vulnerability plugin catalog and Ghidra/Radare integrations |
| **PENGUIN** | Deep target-specific kernel/pseudofile modeling for stubborn Linux devices |
| **FACT** | Multi-user web UI for large-scale firmware archiving and comparison |
| **OFRAK** | Patching and repacking firmware binaries |

---

## Built for Safety

- **Zero implicit `sudo`** — never modifies host packages, kernel settings, or network interfaces behind your back.
- **No host mounts** — root filesystems are packed into ephemeral `ext2` images via unprivileged `mke2fs -d`, never mounted on your host OS.
- **No guest internet or SLIRP** — VMs run with `-nic none`; `--expose` uses a strictly unidirectional `127.0.0.1` `virtio-serial` bridge.
- **Clean Apache-2.0 source** — generic open-source rehosting kernels and static BusyBox helpers (GPL-2.0) are never redistributed in this repo; `./install.sh` or `./apate setup --kernels` downloads them locally on demand.

---

## Running Tests & Cleanup

```bash
# Run all unit & security tests (offline)
PYTHONPATH=src python3 -m unittest discover -s tests -t . -v

# Verify CAS integrity or clean up managed APATE workspace data
./apate doctor --verify-cas --cleanup
./apate purge --dry-run
```

---

## Documentation & Links

- [Master Architecture Specification](docs/architecture/master-spec.md)
- [Upstream License Audit Matrix](docs/licenses/audit-matrix.md)
- [Requirements & Security Traceability](docs/traceability.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)
- [License (Apache-2.0)](LICENSE)
