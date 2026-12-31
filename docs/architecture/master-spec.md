# APATE: Master Project Specification & Implementation Blueprint
**An Adaptive, Evidence-Driven, Sandboxed, Open-Source Firmware Experimentation Framework**

*Document Version:* v1.1-Gap-Patched  
*Project Name:* **APATE**  
*Role:* Authoritative Single Source of Truth for Research Verification, Architecture, Security, Evaluation, and Phased Implementation in Google Antigravity (AGY)  
*Implementation Guardrail:* **Docs-only & AGY governance scaffolding (`docs/`, `AGENTS.md`, `.agents/`) is authorized in Phase 0; application source code (`src/`, `pyproject.toml`, `tests/`) begins in Phase 1 following Track 0A verification.**

---

### Epistemic Classification Legend
Every substantive technical claim in this document is explicitly tagged so verified knowledge is never conflated with engineering recommendations, unverified assumptions, or research hypotheses:
* **`[Verified Fact]`** — Established technical specification, standard OS/virtualization mechanic, mathematical property, or verified peer-reviewed publication fact.
* **`[Research Finding]`** — Empirical result, failure mode, or methodological consensus reported in cited literature.
* **`[Engineering Recommendation]`** — Proposed architectural, security, tooling, or operational design choice grounded in documented trade-off analysis.
* **`[Unverified Assumption]`** — Upstream repository URL, exact `LICENSE` text, pinned commit SHA, DOI, submodule tree, or host resource expectation requiring direct verification in Phase 0 Track 0A.
* **`[Proposed Hypothesis]`** — Candidate scientific contribution to be tested empirically, not an established fact or proven novelty.

---

## 1. Executive Summary

**APATE** is an open-source, local-first, strongly isolated firmware rehosting and experimentation framework. Rather than building a new CPU emulator or re-implementing specialized academic kernel-patchers, APATE orchestrates existing firmware extraction, static analysis, and dynamic rehosting backends inside disposable hardware-virtualized workers, enforces strict W3C PROV-DM evidence provenance, executes deterministic single-delta recovery, validates emulated behavior against researcher-specified security objectives, and exports portable, zero-trust **Experiment Capsules**.

Eight foundational decisions anchor the entire APATE design:
1. **VM-First Isolation with a Hardened Host TCB (`[Engineering Recommendation]`):** Untrusted firmware extraction, imported capsule inspection, and all dynamic rehosting execute inside disposable minimal hardened `QEMU/KVM` worker VMs (**Tier S1**) on the **x86_64 Linux + KVM** reference host. Host-side **Artifact** and **Network Brokers** belong explicitly to the Trusted Computing Base (TCB). The host never mounts guest filesystems, exposes shared folders (`9p`/`virtio-fs`), or parses hostile archives directly. Tier S2 hardened rootless containers are strictly restricted to user-declared known-benign inputs—never untrusted firmware extraction.
2. **Component Decomposition & Execution Dependency Closure (`[Engineering Recommendation]`):** Real embedded firmware packages bundle heterogeneous components (bootloaders, kernels, Linux user-space filesystems, Wi-Fi/radio firmware blobs, auxiliary MCUs). APATE decomposes every component independently during static profiling, scopes v1 dynamic execution to **one primary Target Component**, and explicitly materializes its runtime **Execution Dependency Closure** (kernel, shared libraries, NVRAM, configuration partitions, companion daemons) while cataloging unmodeled companion hardware.
3. **Component-Scoped Provenance-DAG Evidence Independence (`[Engineering Recommendation]`):** Aligned with W3C PROV-DM, every claim is scoped to an exact component, records `claim_scope`, `observation_modality`, `origin_artifact`, `derivation_parents[]`, and `parser_lineage`, and uses one canonical six-value status enumeration (`OBSERVED`, `CORROBORATED`, `CORRELATED`, `HEURISTIC`, `UNKNOWN`, `CONTRADICTED`). Cross-component evidence never corroborates another component's ISA, shared parsers yield `CORRELATED` (never `CORROBORATED`), and static headers never confirm physical hardware properties.
4. **Objective-Scoped Five-Axis Fidelity & Four-Tier Distortion Analysis (`[Engineering Recommendation]`):** Reaching a boot prompt or `HTTP 200` does not validate security behavior. APATE separates *Tier 1 Interface Interaction Tracing*, *Tier 2 Optional Data-Flow Attribution*, *Tier 3 Differential Behavioral Sensitivity & Declarative Security Probes*, and *Tier 4 Ground-Truth Comparison*—prohibiting arbitrary aggregate emulation percentages and distinguishing behavioral sensitivity from proven emulation defects.
5. **Deterministic Offline Core with Strictly Optional AI (`[Engineering Recommendation]`):** All 15 lifecycle states operate deterministically offline with `--ai-mode=off`. Optional AI (`local` or explicitly opt-in `external`) acts strictly as a schema-validated advisory proposer receiving bounded redacted evidence packets and gated by deterministic runtime probes inside copy-on-write checkpoints.
6. **Qualified Licensing Posture & Local Worker Recipes (`[Engineering Recommendation]`):** APATE's core orchestrator is proposed under **Apache-2.0**, invoking copyleft or mixed-license upstream tools via declarative user-executed local build recipes rather than redistributing bundled copyleft images—explicitly recognizing that containerization or process separation does not provide automatic legal protection and mandating a Phase 0 Track 0A pinned-commit and transitive-dependency audit.
7. **Practical Phase 0 Split & Statistically Valid Evaluation (`[Engineering Recommendation]`):** Phase 0 separates mandatory **Track 0A Implementation-Readiness Checks** (blocking Phase 1) from **Track 0B Parallel Research Characterization** (SLR and full seed-set reverse engineering) so the first vertical slice is not unnecessarily delayed. Scientific generalization uses the **hardware model family** as the independent experimental unit, prevents pseudoreplication across repeated trials, and sets final generalization sample size via pilot power analysis.
8. **Antigravity (AGY) Native Governance (`[Engineering Recommendation]`):** Project architecture, ADRs, rules, and repeatable workflows are structured across AGY's native layers (`AGENTS.md`, `.agents/rules/*.md`, `.agents/skills/*/SKILL.md`, and `docs/`) with strict single-phase approval gates and complementary model allocation (`Gemini Carbon` for architecture, TCB security, and gate audits; `Gemini Neon Extra` for scoped module implementation and tests).

---

## 2. Project Vision and Objectives

### 2.1 Vision
Provide embedded security researchers, vulnerability analysts, and academic teams with an open-source, local-first experimentation harness where submitting an unfamiliar firmware image yields:
1. Safe, non-invasive extraction and multi-component profiling with transparent evidence provenance.
2. Objective-aligned backend selection across heterogeneous execution fidelity tiers.
3. Disposable, host-safe KVM worker execution with brokered interactive shell access when a useful execution state is achieved.
4. Deterministic failure diagnosis and reversible single-delta adaptation.
5. An honest, objective-scoped Fidelity and Distortion Report exposing every mock, substitution, and unmodeled dependency.
6. A portable, zero-trust **Experiment Capsule** enabling independent inspection and replay.

### 2.2 Core Objectives
* **O1 — Host Protection & Verifiable Non-Invasiveness:** Shield the researcher's host OS, filesystem, network, and pre-installed cybersecurity tools from hostile firmware archives, parser exploits, and privileged legacy rehosters (`--privileged` Docker, host `/dev` mounts, host routing edits).
* **O2 — Epistemic Transparency:** Distinguish directly observed structural declarations, independently corroborated findings, correlated parser outputs, heuristics, manual overrides, and AI proposals without fabricating physical hardware certainty.
* **O3 — Orchestration Over Reinvention:** Integrate proven extraction (`Unblob`, `Binwalk v3`, evaluated candidates) and rehosting engines (`Direct QEMU`, `PENGUIN`, bake-off-selected user-space backend) through stable adapter interfaces.
* **O4 — Objective-Driven Progressive Fidelity:** Select the least-expensive execution strategy capable of answering the researcher's security question, and refuse execution honestly when no available backend meets the objective's minimum fidelity floor.
* **O5 — Scientific Reproducibility:** Capture pinned tool/worker digests, deterministic configuration overlays, virtual RTC/RNG seeds, multi-run stability variance, and non-executing capsule inspection.
* **O6 — Complete Offline Operation Without AI:** Deliver full deterministic utility offline; keep AI strictly optional, advisory, and probe-gated.

*Central Optimization Principle:* Optimize for the number of **useful, secure, reproducible, and scientifically defensible firmware experiments** researchers can perform—never for the raw number of firmware images coerced into printing a boot prompt.

---

## 3. Scope and Non-Goals

### 3.1 Minimum Useful v1 Scope (`[Engineering Recommendation]`)
* **Tier-1 Reference Host:** `x86_64` Linux with KVM (`/dev/kvm`), minimum 16 GB RAM, 4 physical cores, 50+ GB SSD (32+ GB RAM recommended for heavy symbolic execution or headless Ghidra).
* **v1 Execution Domain:** Embedded Linux firmware (MIPS EL/EB, ARM EL/HF, AArch64, x86/x86_64) executing **one primary Target Component plus its Execution Dependency Closure** per experiment.
* **v1 Static Profiling Domain:** Multi-component decomposition covering Linux and non-Linux/bootloader/radio/MCU blobs (cataloged statically even when execution is deferred).
* **v1 Isolation:** Minimal hardened `QEMU/KVM` worker VMs (**Tier S1** mandatory default for untrusted static extraction, capsule inspection, and dynamic execution) + `virtio-vsock` **Artifact Broker (TCB)** + isolated user-space **Network Broker (TCB)** + strictly scoped **Tier S2** rootless containers for user-declared known-benign static scans only.
* **v1 Backends:** `Direct QEMU` (reference baseline), `PENGUIN` (Level 4 full-system), and one Phase 0 Track 0A bake-off winner among `FIRMWELL`, `FIRMENSTEIN`, or `Greenhouse` (Level 2–3 user-space).
* **v1 Core Capabilities:** Provenance-DAG `FirmwareProfile`, Capability Registry, Execution Dependency Closure planner, single-delta deterministic recovery, 5-axis Fidelity Report with Tier 1 & Tier 3 security probes, zero-trust RO-Crate Experiment Capsules, and local-first CLI (`apate`).

### 3.2 Explicit Non-Goals & Post-v1 Deferrals
* **Non-Goal — New CPU Emulator:** APATE does not build a custom binary translator or replace QEMU/Renode.
* **Non-Goal — Universal Firmware Compatibility:** Hardware-keyed encrypted firmware, proprietary Wi-Fi/baseband silicon, cycle-accurate timing/clock-tree race conditions, and physical fault-injection targets cannot be validly emulated in pure software; APATE reports `BLOCKED` or `INADEQUATE` honestly.
* **Non-Goal — Microservices or Cloud SaaS:** v1 is strictly local-first (no Kubernetes, Redis, Celery, or host PostgreSQL daemon).
* **Non-Goal — Native Windows (Non-WSL2):** Permanently unsupported due to absence of Linux KVM/POSIX rehosting primitives.
* **Deferred Post-v1:** Tier-2 MCU/RTOS dynamic execution backends (`Renode`, `Fuzzware`, `HALucinator`), vendor `.ko` kernel-module backend (`Pandawan`), physical hardware-in-the-loop comparison (`Avatar²`), multi-SoC heterogeneous co-simulation, Tier-3 hosts (WSL2 nested Hyper-V, macOS Apple Silicon `Virtualization.framework`), web dashboard UI, and Optional AI Plugin (Phase 11, strictly post-core).

---

## 4. Research Background

### 4.1 Embedded Linux Rehosting Evolution (`[Research Finding]`)
1. **Systematization of Rehosting:** Fasano et al. (*SoK: Enabling Security Analyses of Embedded Systems via Rehosting*, ACM AsiaCCS 2021) and Wright et al. (*Challenges in Firmware Re-Hosting, Emulation, and Analysis*, ACM Computing Surveys 2021) establish the core trade-off between **scalability** (abstracting/stubbing hardware) and **fidelity** (faithfully reproducing target peripherals, drivers, and timing).
2. **Heuristic Full-System Kernel Substitution (2016–2020):**
   * **Firmadyne** (Chen et al., NDSS 2016) introduced automated rootfs extraction, generic instrumented Linux kernel substitution, `libnvram` `LD_PRELOAD` hooking, network inference, and `QEMU-system` execution.
   * **FirmAE** (Kim et al., ACSAC 2020) extended Firmadyne with five arbitration heuristics (boot, network, NVRAM, dual-architecture, filesystem), increasing service reachability while retaining brittle network inference, host-level privileged setup, and sparse runtime diagnostics.
3. **User-Space Specialization & Binary Kernel Modules (2023–2024):**
   * **Greenhouse** (Tay et al., USENIX Security 2023) isolated single network services in patched `QEMU-user` + `chroot` via an iterative `Runner`/`Checker`/`Fixer` patching loop, exporting standalone Docker containers for AFL++ fuzzing.
   * **FirmSolo** (Angelakopoulos et al., USENIX Security 2023) compiled custom Linux kernels matched to vendor `.ko` kernel-module symbols and `vermagic`.
   * **Pandawan** (USENIX Security 2024; `[Unverified Assumption]` exact full author list, DOI, and commit pending Phase 0A) expanded FirmSolo into holistic user-space and kernel-module rehosting instrumented with `PyPANDA`.
4. **Declarative Full-System & Dependency-Aware Multi-Process Rehosting (2025–2026):**
   * **PENGUIN** (MIT Lincoln Laboratory, NDSS Workshop on Binary Analysis Research [BAR] 2025; `[Unverified Assumption]` exact paper citation/DOI and pinned commit pending Phase 0A) reframed full-system rehosting around *"configuration, not code"*: declarative YAML target configs, immutable rootfs tarballs, dynamic `/proc` and `/dev` pseudofile modeling, PENGUIN VPN (eliminating host TAP manipulation), root shell instrumentation, and configuration minimization—while explicitly highlighting run-to-run non-determinism as an open research challenge.
   * **FIRMWELL** (NDSS 2026) and **FIRMENSTEIN** (USENIX Security 2026) extend user-space rehosting to multi-process `init`/daemon dependency graphs with blocking-process repair and API-centric intervention code synthesis, respectively (`[Unverified Assumption]`: exact paper metadata, canonical repos, licenses, and integration maturity require direct Phase 0A inspection).
   * **Emerging LLM/Agentic Recovery Preprints (2026):** Recent preprints exploring closed-loop LLM recovery with typed non-mutating overlays highlight causal hallucination risks under noisy observability (`[Unverified Assumption]`: publication status and artifact maturity unverified), reinforcing APATE's strict deterministic-core and probe-gated AI design.

### 4.2 MCU, Bare-Metal, and Peripheral Modeling (`[Research Finding]`)
Without POSIX OS abstractions, bare-metal and RTOS firmware directly manipulates vendor-specific MMIO registers, DMA controllers, timers, and interrupt lines:
* **Automated MMIO/DMA Modeling for Fuzzing:** **P2IM** (Feng et al., USENIX Security 2020) dynamically categorized MMIO registers; **DICE** (Mera et al., IEEE S&P 2021) added automated DMA input channel emulation; **uEmu** (Zhou et al., USENIX Security 2021) applied S2E symbolic execution to learn register rules; **Fuzzware** (Scharnowski et al., USENIX Security 2022) used localized `angr` symbolic execution per MMIO access atop Unicorn/AFL++ for high fuzzing throughput; **SEmu** (Zhou et al., ACM CCS 2022) extracted condition-action register rules from vendor manuals via NLP and introduced a hardware-trace edit-distance fidelity metric; **Hoedur** (USENIX Security 2023) and **MultiFuzz** (USENIX Security 2024) (`[Unverified Assumption]` exact citations/DOIs pending Phase 0A) separated fuzz inputs into multi-stream per-peripheral channels.
* **HAL Interception, Cycle-Approximate & Hybrid Systems:** **HALucinator** (Clements et al., USENIX Security 2020) hooked vendor HAL APIs in Python; **Renode** (Antmicro) provides deterministic virtual-time `.repl` SoC/bus/sensor models; **Avatar²** (Muench et al., NDSS BAR 2018) and **Pretender** (Gustafson et al., RAID 2019) incorporate physical hardware via JTAG/SWD forwarding or trace learning.

### 4.3 Influential Research Outside Firmware Security (`[Research Finding]`)
* **Multi-Fidelity Simulation:** Peherstorfer, Willcox, and Gunzburger (*Survey of Multifidelity Methods in Uncertainty Propagation, Inference, and Optimization*, SIAM Review 2018) formalize routing across low- and high-fidelity models subject to accuracy requirements.
* **Simulation Verification & Validation (V&V) and Digital Twins:** Sargent (*Verification and Validation of Simulation Models*, Journal of Simulation 2013) proves that model validity is strictly relative to an intended purpose, never a universal score; Rasheed et al. (*Digital Twin: Values, Challenges and Enablers From a Modeling Perspective*, IEEE Access 2020) formalize physical-virtual discrepancy auditing.
* **HW/SW Co-Simulation:** **gem5** (Binkert et al., ACM SIGARCH 2011), **IEEE 1666 SystemC**, and **Renode–Verilator** integrate heterogeneous simulation abstraction levels.
* **Sandbox Orchestration & MicroVMs:** **DRAKVUF** (Lengyel et al., ACSAC 2014) and **CAPEv2/Cuckoo** pioneered automated disposable-VM detonation, network sinkholing, and artifact collection; **Firecracker** (Agache et al., USENIX NSDI 2020), **Cloud Hypervisor**, **Kata Containers**, and **gVisor** formalize shared-kernel versus hypervisor isolation boundaries.
* **Provenance, Reproducibility & Empirical Statistics:** **W3C PROV-DM** (Moreau & Missier, 2013), **Nix** (Dolstra et al., USENIX LISA 2004), **ReproZip** (Chirigati et al., ACM SIGMOD 2016), **RO-Crate** (Soiland-Reyes et al., Data Science 2022), **in-toto** (Torres-Arias et al., USENIX Security 2019), **Sigstore** (Newman et al., ACM CCS 2022), **Evaluating Fuzz Testing** (Klees et al., ACM CCS 2018), and **Pseudoreplication** (Lazic, BMC Neuroscience 2010).

---

## 5. Existing Tools and Competitive Analysis

*Cross-Paper Comparison Policy (`[Research Finding]`):* Published boot rates, basic-block counts, and runtimes are **never compared directly across different papers** because corpora, vendor mixes, hardware, timeouts, and success criteria differ.

### 5.1 Embedded Linux Rehosting Backends

| Project & Canonical Repo | Execution Model & Targets | Reusable Capabilities | Limitations & Privilege Requirements | License & Verification Status | Position in APATE (`[Engineering Recommendation]`) |
|---|---|---|---|---|---|
| **Direct QEMU** (`gitlab.com/qemu-project/qemu`) | `qemu-system` & `qemu-user`; ARM, AArch64, MIPS, x86, RISC-V, PPC | Unprivileged execution, GDB stub, deterministic `-icount`, TCG plugins, QCOW2 overlays | Zero automated vendor firmware heuristics (NVRAM, init, NICs) | **GPL-2.0** primary (mixed BSD/MIT/LGPL) `[Verified Fact]`; pinned distro version audited in Phase 0A | **v1 Reference Baseline Adapter** (Phase 5: validates isolation, brokers, profiles, capsules). |
| **PENGUIN** (`github.com/rehosting/penguin`) | Full-system patched `QEMU-system` + substituted generic kernels; 32/64-bit ARM, MIPS (EL/EB), x86 | Declarative YAML configs, immutable rootfs tar, dynamic `/proc` & `/dev` pseudofile/`ioctl` models, PENGUIN VPN, root shell (`strace`/`gdbserver`), PyPlugins, config minimization | No vendor `.ko` modules; documented non-determinism; container/Nix + TUN (`[Unverified Assumption]` rootless limits) | **GPL-2.0** + MIT LL U.S. Gov DFARS notice (verify pinned commit & submodules in local build) | **v1 Primary Level 4 Full-System Backend** (Phase 6: user-built inside KVM worker VM). |
| **FIRMWELL** (`github.com/qc9c/FIRMWELL`) | Multi-process **user-space** (`QEMU-user` + `init`/daemon tree in container); embedded Linux | Multi-process `init` + daemon graph rehosting, blocking-process detection, progressive repair | User-space only (no kernel/firewall/driver fidelity); elevated privileges (`--privileged`, `/dev` reported) | **GPL-3.0** (verified via GitHub; pinned commit audited in local recipe) | **Phase 0A Bake-Off Candidate** for v1 Level 2–3 User-Space Backend (strictly inside KVM worker VM). |
| **FIRMENSTEIN** (`github.com/Firmenstein/Firmenstein` + `GuestWeave`) | User-space service rehosting via API Dependency Graph & API-centric intervention code synthesis | Automated API-level intervention generation + Rust `GuestWeave` / LibAFL-QEMU runtime | Service-scoped; requires API synthesis step | **Apache-2.0** (verified via GitHub for both repos; pinned commit audited in local recipe) | **v1 Preferred Level 2–3 User-Space Backend** (Apache-2.0 compatible; fallback `Greenhouse`/`FIRMWELL`). |
| **Greenhouse** (`github.com/sefcom/greenhouse`) | Single-service **user-space** (`gh-qemu5` + `chroot`); 32-bit MIPS, ARM, x86 | Iterative `Runner`/`Checker`/`Fixer` patching (`angr`/`radare2`), `bind()` NIC hooks, standalone AFL++ export | Single binary only (no multi-process IPC or `.ko`); older QEMU 5 fork; heavy symbolic RAM/disk use | BSD/mixed repo + **GPL-2.0** QEMU & LGPL/BSD deps (verify pinned commit) | **Phase 0A Bake-Off Fallback** (single-service fuzzing fallback). |
| **Pandawan** (`github.com/BUseclab/Pandawan`) | Full-system (`QEMU`/`PyPANDA` + custom-compiled kernels); 32-bit MIPS, ARM | Loads vendor binary `.ko` modules (subsuming **FirmSolo**) + `PyPANDA` syscall/coverage/taint plugins | Slow kernel compilation; prototype stability; `--privileged` Docker + host kernel tuning notes | **MIT** repo (verified via GitHub); **GPL-2.0** PyPANDA & Linux kernels | **Deferred Post-v1** (specialized Level 5 `.ko` driver backend; **FirmSolo** not separately integrated). |
| **FirmAE** (`github.com/pr0v3rbs/FirmAE`) | Full-system (`QEMU-system` + prebuilt kernels + `libnvram` + 5 heuristics); 32-bit MIPS/ARMEL | Historical benchmark baseline (subsumes **Firmadyne**) | Brittle `inferNetwork` hangs; ancient kernels; requires `root`/`losetup`/`mount`/TAP; stagnant maintenance | Repo **MIT** (`[Unverified Assumption]` commit); prebuilt kernels/QEMU **GPL-2.0** | **Evaluation Baseline Only** (Phase 12 scientific baseline; not a primary production backend). |

### 5.2 MCU & Bare-Metal Emulation Tools (Cataloged Statically in v1; Execution Deferred Post-v1)

| Project & Canonical Repo | Core Mechanism | Limitations | License Status | Post-v1 Role |
|---|---|---|---|---|
| **Renode** (`github.com/renode/renode`) | Deterministic virtual-time C#/Python SoC, bus, IRQ, DMA & sensor models (`.repl`) | Zero automatic inference for undocumented custom SoCs | **MIT** (`[Unverified Assumption]` bundled runtime/models Phase 0A) | Primary Tier-2 MCU backend for known SoCs. |
| **Fuzzware** (`github.com/fuzzware-fuzzer/fuzzware`) | Local `angr` symbolic MMIO modeling + Unicorn/AFL++ forkserver | Minimal per-access models lose complex multi-register state; manual DMA config | **Apache-2.0** core; **GPL-2.0** Unicorn (`[Unverified Assumption]` commit Phase 0A) | Primary Tier-2 automated MCU fuzzing backend. |
| **HALucinator** (`github.com/ucsb-seclab/halucinator`) | Python interception of vendor HAL APIs via `avatar2` + `avatar-qemu` | Breaks on stripped/bare register code without known HAL | Mixed (`avatar2` Apache-2.0, `avatar-qemu` **GPL-2.0**; verify Phase 0A) | Optional HAL-level MCU backend. |
| **Avatar²** (`github.com/avatartwo/avatar2`) | Hybrid orchestration forwarding unmodeled MMIO to physical JTAG/SWD targets | Requires physical hardware; high forwarding latency | **Apache-2.0** core (OpenOCD/QEMU **GPL-2.0**; verify Phase 0A) | Post-v1 Tier-4 physical-to-virtual ground-truth comparator. |
| **P2IM / DICE / uEmu / SEmu / Hoedur / Pretender** | Dynamic MMIO, DMA, symbolic, datasheet NLP, multi-stream, or hardware trace modeling | Legacy OS builds (`P2IM`/`DICE`/`uEmu`); hardware requirement (`Pretender`); **Hoedur AGPL-3.0** (`[Unverified Assumption]`) | Mixed; AGPL-3.0 requires strict review | Reference literature only (superseded for integration by Renode/Fuzzware). |

### 5.3 Static Extraction and Analysis Tools

| Tool & Canonical Repo | Function & Strengths | Limitations & Risks | License Status | Position in APATE |
|---|---|---|---|---|
| **Unblob** (`github.com/onekey-sec/unblob`) | Chunk-validated recursive container & filesystem extraction with structured JSON output | Heavy Python + external native system extractors (`sasquatch`, `7z`, etc.) | **MIT** core (verified via GitHub); mixed GPL/LGPL system extractors | **Primary v1 Container & Filesystem Extractor** (inside Tier S1 Analysis VM). |
| **Binwalk v3** (`github.com/ReFirmLabs/binwalk`) | Rust rewrite; fast entropy analysis + size-aware header carving | Recursive carving requires external depth/size caps; calls external tools for some formats | **MIT** (verified via GitHub/crates.io) | **Primary v1 Entropy Analyzer & Secondary Carver** (inside Analysis VM). |
| **Moria** (`github.com/nmatt0/moria`) | Sudo-less, bounds-checked, 1st-party C++ identification-first firmware extractor | Young project; legacy vendor format recall validated against `Unblob` | **MIT** (verified via GitHub) | **Primary/Complementary v1 Extractor** (inside Analysis VM; fallback `Unblob`+`Binwalk v3`). |
| **Mithril** (`github.com/nmatt0/mithril`) | Offline SBOM (CycloneDX/SPDX), CVE/KEV, license, and credential/key scanner | External CVE feed terms verified per feed | **MIT** (verified via GitHub) | **Primary v1 Static Security & SBOM Scanner** (inside Analysis VM; fallback built-in ELF/credential scanner). |
| **GNU Binutils (`readelf`/`objdump`) & `pyelftools`** | Authoritative ELF header, ABI, interpreter, dynamic symbol, and section inspection | ELF-only (paired with DTB/`dtc` and bare-metal heuristics) | Binutils **GPL-3.0**; `pyelftools` Public Domain `[Verified Fact]` | **Core v1 Structural Inspector** (inside Analysis VM). |
| **Ghidra Headless** (`github.com/NationalSecurityAgency/ghidra`) | Deep disassembly, bare-metal load-address heuristics, NVRAM/symbol cross-referencing | Heavy (~1 GB + JDK; requires 6–8 GB Static-Heavy VM profile) | **Apache-2.0** `[Verified Fact]` | **Selective Opt-In Heavy Analyzer** (only on unresolved/bare-metal targets). |
| **EMBA / FACT / Firmwalker** | Standalone full-pipeline Linux/RTOS scanners (`EMBA`/`FACT`) or legacy shell script (`Firmwalker`) | `EMBA`/`FACT` are **GPL-3.0** monoliths (`[Verified Fact]`); `Firmwalker` is noisy/obsolete | **GPL-3.0** (`EMBA`/`FACT`) | **Not Integrated in Core** (export compatible SBOM/JSON outputs instead). |

### 5.4 Qualified Licensing and Distribution Posture
* **No Automatic Legal Shield from Containers or Process Separation (`[Verified Fact]`):** Containerization and process isolation are *technical security boundaries*, not automatic legal safe harbors. Whether two components constitute separate works ("mere aggregation") or a single combined/derivative work under GPL-2.0 or GPL-3.0 depends on exact license terms, degree of technical coupling, distribution arrangement, and jurisdiction.
* **Distribution & Network Triggers (`[Verified Fact]`):** Publishing prebuilt OCI container or VM images containing GPL-2.0/GPL-3.0 binaries (e.g., QEMU, Linux kernels, PENGUIN, GNU Binutils) generally constitutes conveyance and typically triggers corresponding-source obligations for every copyleft package inside the image. AGPL-3.0 adds remote network-interaction obligations if modified versions are offered over a network.
* **Six Separate Legal Artifacts (`[Verified Fact]`):** Research projects separate paper copyright, repository code license, vendored/patched binary licenses, base container OS packages, vulnerability feed terms (NVD/OSV/EPSS), and proprietary vendor firmware copyrights.
* **Candidate Architecture Decision (`[Engineering Recommendation]`):** Propose **Apache-2.0** for APATE's orchestrator core and distribute **declarative user-executed local build recipes** (pulling upstream tools directly from canonical repositories onto the researcher's machine) rather than redistributing bundled copyleft images or proprietary firmware.
* **Mandatory Phase 0 Track 0A Audit (`[Unverified Assumption]`):** Inspect raw `LICENSE`/`COPYING` files, SPDX headers, pinned commit SHAs, submodules, and transitive dependencies for every selected tool and complete compliance review before public release. *(Engineering policy here is not formal legal advice.)*

---

## 6. Consolidated Firmware Problem Taxonomy

The initial 64 practitioner challenges consolidate into **8 causal domains (25 distinct technical problems)**, explicitly separating software-emulatable issues from hardware-bound limitations.

| ID & Domain | Underlying Difficulty & Why Existing Tools Struggle | Automatable? | Hardware Required? | APATE Approach, Dependencies & Known Limitations |
|---|---|---|---|---|
| **P01 (D1) Encrypted / Signed Containers** | Vendor AES/XOR encryption or OTP/eFUSE-sealed boot chains yield high uniform entropy ($\approx 7.9\text{–}8.0$ bits/byte) and zero carved filesystems. | Low (known public keys only) | **Yes** (unknown OTP/HSM keys) | Entropy + header classification; apply verified offline vendor decryptors when matched; otherwise **halt cleanly at Level 1 (`BLOCKED_ENCRYPTED`)**. |
| **P02 (D1) False-Positive Carving, NAND OOB & Archive Bombs** | Naive magic-byte carving without size/CRC checks corrupts rootfs; raw NAND dumps retain OOB/ECC bytes; malicious symlinks/zip bombs crash or compromise host extractors. | High | No | Run extraction ensemble inside quota-capped Tier S1 Analysis VM; reconcile manifests by hash; detect/strip NAND OOB geometry where identifiable; zero host archive parsing. |
| **P03 (D1) Unavailable Physical Acquisition Interfaces** | Disabled JTAG/SWD fuses, unpopulated UART headers, BGA flash packages. | None | **Yes** | Out of software scope; accept partial dumps and record missing bootloader/NVRAM regions explicitly as `UNKNOWN`. |
| **P04 (D2) ISA, Endianness, ABI & Float-ABI Mismatch** | Mixed ARM/Thumb, soft/hard float, MIPS O32/N32, or stripped headers trigger `SIGILL` or `init` panic. | High (Linux); Semi-auto (Raw) | No | Structural ELF `e_machine`/`e_flags`/interpreter consensus per component; preserve conflicts as `CONTRADICTED` rather than silently guessing. |
| **P05 (D2) Unknown Load Address & Stripped Symbols** | Raw MCU `.bin` images omit ELF program headers and symbols; wrong load addresses crash immediately. | Semi-auto | No | Cortex-M vector-table heuristics + opt-in Ghidra Headless tagged `HEURISTIC` (never `OBSERVED`); MCU execution deferred post-v1. |
| **P25 (D2) Heterogeneous Multi-SoC / Companion Blob Conflation** | Single update packages bundle host Linux rootfs alongside Wi-Fi ARM/MIPS/Hexagon blobs and auxiliary MCU images; single-arch profilers falsely conflict. | Semi-auto | No | **Component-Oriented Decomposition:** isolate typed components with independent ISAs and evidence; execute one Target Component + its Execution Dependency Closure. |
| **P06 (D3) Rootfs Mount, MTD/NAND & Filesystem Semantics** | Substituted kernels lack vendor FS drivers or `/dev/mtdblock*` geometry; read-only squashfs or broken `/var` permissions crash services. | Medium–High | No | Keep original rootfs immutable in CAS; materialize writable ext2/ext4 QCOW2 + virtual `/dev/mtd*` pseudofile overlays inside Execution VM. |
| **P07 (D3) Init Entrypoint & Multi-Service Deadlocks** | Custom vendor `init` scripts block waiting on hardware daemons or IPC sockets (`Attempted to kill init!`). | Medium–High | No | Route to bake-off user-space multi-process backend or `PENGUIN` `InitFinder` + process-tree tracing to isolate blocking services. |
| **P08 (D3) Missing NVRAM, Device Identity & Persistent State** | Services query `nvram_get()` for LAN IP, model ID, MAC, or auth hashes and exit or silently bypass auth when `NULL`. | Partial | No | Extract static defaults from `/etc/defaults`/binaries + trace runtime NVRAM misses to apply **reversible external KV overlays** quarantined to the experiment; audit via Tier 3 sensitivity probes. |
| **P09 (D3) `.ko` Kernel-Module & Vendor `ioctl` Mismatch** | Generic substituted kernels fail `insmod` (`vermagic`/struct mismatch) and return `ENOTTY` on vendor `/dev/*` `ioctl`s. | Medium (high compute) | Hardware-locked `.ko` needs silicon | User-space/web objectives use `PENGUIN` pseudofile/`ioctl` models or user-space backend; `.ko` driver objectives cleanly refused as `INADEQUATE` in v1 (deferred to post-v1 `Pandawan`). |
| **P10 (D3) Entropy Starvation & RTC / Wall-Clock Drift** | Blocking `/dev/random` stalls HTTPS/SSH keygen; epoch-0 RTC breaks TLS cert validation. | High | No | Attach `virtio-rng` and explicit recorded virtual RTC seed (defaulting to firmware build timestamp + offset) in every Execution VM. |
| **P11 (D4) Network Inference Hangs & VLAN / Bridge Mismatches** | Hardcoded NIC names (`eth0.1`, `br0`, `ra0`) and switch configs stall heuristic TAP scripts (`FirmAE`). | High | No | Use `PENGUIN VPN` / socket-bind telemetry + isolated user-space Network Broker inside VM; synthesize virtual NICs/VLANs from observed `bind()`/`SIOCSIFADDR` events. |
| **P12 (D4) Wi-Fi, Cellular Baseband & Hardware Network Offload** | Proprietary wireless drivers, cellular modems, and hardware NAT/crypto accelerators lack QEMU models. | Stub-only | **Yes** (real driver/RF testing) | Stub interface for LAN/web objectives (`Stubbed`); cleanly refuse Wi-Fi/modem driver objectives as `INADEQUATE`. |
| **P13 (D4) Cloud Phone-Home & Broadcast/Multicast Discovery** | Isolated VMs block vendor cloud activation APIs and LAN SSDP/mDNS/DHCP broadcasts. | High | No | Default-deny WAN/LAN egress; provide optional **in-VM sinkhole/mock responders** (DHCP, DNS, HTTP/TLS, multicast) explicitly recorded in Capsule. |
| **P14–P15 (D5) MCU MMIO, DMA, Bus & Sensor Interactions** | Undocumented stateful SoC registers, DMA descriptor rings, SPI/I2C/ADC sensors, chained IRQs. | Partial | Often | Catalog statically in v1; defer dynamic execution to post-v1 `Renode` (verified `.repl`) and `Fuzzware` (symbolic MMIO). |
| **P16 (D5) Timing, Clock-Tree, Watchdog, Power & Electrical Physics** | QEMU TCG binary translation lacks cycle-accurate clocks, realistic thread interleaving, analog/RF physics, and real watchdog/power transitions. | **Not automatable in software** | **Yes** | Permanently classified as unsupported in pure software emulation; never falsely approximated. |
| **P17 (D6) Low Fuzzing Throughput & HAL Coupling** | Full-system VM resets yield low exec/sec; fuzzers stall behind unmodeled hardware checks. | High | No | Progressive Fidelity routing selects Level 2–3 user-space or post-boot snapshots whenever objective permits. |
| **P18 (D6) Emulation-Artifact False Positives & Missing-Hardware False Negatives** | Over-broad patches or blank NVRAM mocks create fake crashes/bypasses or mask real bugs (`PENGUIN` BAR 2025). | Partial | **Yes** (ground-truth proof) | 4-Tier Evidential Distortion Framework (Tier 1 interaction tracing + Tier 3 declarative probes & differential sensitivity) + single-delta minimal patching. |
| **P19 (D6) Poor Observability & Mutable-State Contamination** | Missing `strace`/`gdbserver`; dirty disk state leaks between test runs. | High | No | Always execute on ephemeral QCOW2 CoW overlays; inject static instrumentation via backend overlay; measure run-to-run stability. |
| **P20–P22 (D7) Dependency Drift, OOM/Disk Exhaustion & Non-Reproducibility** | Legacy Ubuntu/QEMU forks pollute hosts; symbolic execution OOMs hosts; unpinned setups cannot replay. | High | No | Pinned local worker recipes, strict per-VM RAM/CPU/disk quotas, config+CoW checkpoints, and zero-trust RO-Crate Capsules recording non-determinism variance. |
| **P23–P24 (D8) Privileged Container Escape & Hostile Parser Exploits** | Legacy rehosters require `--privileged -v /dev:/host/dev`; malicious archives exploit C extractors sharing host kernel or host brokers. | High | No | Mandatory Tier S1 minimal hardened `QEMU/KVM` worker VMs for all untrusted workloads + hardened zero-host-parsing `virtio-vsock` Artifact Broker TCB. |

---

## 7. Research Gap and Contribution Assessment

Comparing APATE against both firmware rehosting and adjacent fields (multi-fidelity simulation, simulation V&V, digital twins, HW/SW co-simulation, malware sandboxes, and reproducible-science packaging) strictly prevents unsustainable novelty claims.

| Capability | Classification | Closest Prior Art (Firmware & Adjacent Domains) | Scoped Remaining Question (`[Proposed Hypothesis]`) |
|---|---|---|---|
| **Disposable VM Sandbox Orchestration** | **Reused Engineering Foundation** *(Not Novel)* | DRAKVUF (ACSAC 2014), CAPEv2, Qubes OS, Firecracker (NSDI 2020), Cloud Hypervisor, Kata Containers | Domain-specific systems integration safely encapsulating privileged Linux firmware rehosters without host mutation. |
| **Portable Experiment Capsules** | **Reused Packaging Standard** *(Domain Profile)* | RO-Crate (2022), ReproZip (2016), Nix (2004), SLSA/in-toto (2019), Sigstore (2022), PENGUIN YAML/Nix | Domain profile capturing reversible intervention chains, non-determinism variance, hash-referenced proprietary firmware, and zero-trust non-executing import. |
| **Objective-Driven Progressive Fidelity Routing Over Execution Closures** | **`[Proposed Hypothesis H1]`** *(SLR-Gated)* | Multi-fidelity model management (Peherstorfer et al., 2018); gem5 CPU modes (2011); Greenhouse to FirmAE fallback | *Hypothesis:* Encoding firmware security objectives as hard/soft capability constraints over explicit Execution Dependency Closures reduces setup/compute overhead and prevents invalid backend selection relative to locked single-backend execution. |
| **Hardware-Optional Objective-Scoped Fidelity & Distortion Reporting** | **`[Proposed Hypothesis H2]`** *(SLR-Gated)* | Simulation V&V (Sargent, 2013); Digital Twin discrepancy monitoring (Rasheed et al., 2020); SEmu edit distance (CCS 2022); PENGUIN patch minimization (BAR 2025) | *Hypothesis:* Combining Tier 1 interface interaction tracing, Tier 3 differential behavioral sensitivity, and declarative security probes detects emulation-distorted or inadequate environments substantially better than boot/HTTP-200 proxies when physical hardware is absent. |

*Novelty Discipline:* Neither H1 nor H2 is claimed as established novelty until the formal **Phase 0 Track 0B PRISMA-style Systematic Literature Review (SLR)** audits security and simulation venues (2015–2026) and Phase 12 empirical evaluation quantifies measurable gains.

---

## 8. Requirements Specification

### 8.1 Functional Requirements
* **FR-01 (Immutable Intake):** Accept firmware images (`.bin`, `.img`, `.trx`, `.chk`, `.tar`, `.elf`, etc.), compute SHA-256, and ingest into local Content-Addressed Storage (CAS) with application-enforced write-once integrity without modifying source files.
* **FR-02 (VM-Isolated Static Extraction):** Extract untrusted firmware strictly inside a disposable Tier S1 Analysis VM, streaming opaque rootfs blobs through the Artifact Broker into CAS with zero host archive parsing.
* **FR-03 (Multi-Component Decomposition & PROV-DM Profiling):** Decompose firmware into typed `FirmwareComponent`s and attach component-scoped W3C PROV-DM `EvidenceRecord`s using the canonical 6-value evidence-status enumeration (`OBSERVED`, `CORROBORATED`, `CORRELATED`, `HEURISTIC`, `UNKNOWN`, `CONTRADICTED`).
* **FR-04 (Execution Dependency Closure Planning):** Build an `ExperimentScope` linking `research_objective`, single v1 `target_component`, materialized `execution_closure[]` (`Native`, `Substituted`, `Synthesized`), `unmodeled_dependencies[]`, and `static_only_components[]`.
* **FR-05 (Capability-Based Backend Selection):** Filter backends via strict hard constraints (domain, ISA/ABI, objective fidelity floor, host isolation policy) and rank eligible backends deterministically by progressive fidelity, observability, and overlay support.
* **FR-06 (Compositional Configuration & Single-Delta Recovery):** Compose reversible overlays atop immutable base inputs; monitor ordered milestones `M1`–`M7`; classify failures via deterministic signatures; apply strictly one evidence-backed delta per retry with automatic rollback on regression; enforce hard stop conditions.
* **FR-07 (Controlled Interactive Workspace):** Provide a brokered guest shell over `virtio-vsock` and explicit unidirectional `127.0.0.1` port-forwarding into guest services when a useful execution state is reached.
* **FR-08 (Objective-Specific Probes & 5-Axis Truth Reporting):** Execute Tier 1 interface tracing and Tier 3 declarative security probes + differential behavioral sensitivity perturbations; emit machine-readable JSON and self-contained static HTML Fidelity Reports (zero aggregate percentages).
* **FR-09 (Zero-Trust Experiment Capsules):** Export and safely inspect/replay RO-Crate-aligned capsules preserving host/hypervisor metadata, tool/worker digests, virtual RTC/RNG seeds, redaction manifests, multi-run stability variance, and append-only replay provenance.
* **FR-10 (Offline Deterministic Core & Optional AI):** Operate 100% offline with `--ai-mode=off`; support opt-in `local` or `external` advisory AI proposals validated through schema checks and deterministic runtime probes.

### 8.2 Non-Functional & Security Requirements
* **NFR-01 (Verifiable Host Non-Invasiveness):** Conform strictly to Section 12.7: isolated user-space CLI install, bounded XDG directories, zero implicit `sudo`, zero host package/network/tool mutations, read-only `preflight`, and verifiable `purge`.
* **NFR-02 (Mandatory Tier S1 Isolation for Untrusted Inputs):** Untrusted firmware extraction, untrusted capsule inspection, and all dynamic full-system/privileged rehosting backends require disposable KVM worker VMs (**Tier S1**); no casual override permits untrusted extraction in shared-kernel containers.
* **NFR-03 (Reference Host Resource Compliance):** Run cleanly on the Tier-1 Reference Host (`x86_64` Linux + KVM, 16 GB RAM min, 4 cores, 50+ GB SSD, default concurrency = 1) with strict per-worker RAM, vCPU, sparse disk, and wall-clock limits.
* **NFR-04 (Local-First Modular Monolith):** Zero mandatory background microservices, message queues, or host database daemons.
* **NFR-05 (Graceful Failure & Epistemic Honesty):** Never fabricate hardware properties, silently overwrite conflicts, or misclassify inadequate emulation as valid security testing.

---

## 9. Complete System Architecture

### 9.1 Architectural Topology & Trust Boundaries

APATE is an **unprivileged local-first modular monolith** on the host orchestrating **disposable minimal hardened `QEMU/KVM` worker VMs** across explicit host-side TCB brokers.

```mermaid
flowchart TB
    subgraph HOST["UNPRIVILEGED HOST (x86_64 Linux + KVM Reference Platform)"]
        direction TB
        subgraph CP["Host Control Plane (Host TCB - Unprivileged Python)"]
            CLI["CLI (apate)"]
            FSM["Workflow State Machine (S1-S15) & Experiment Manager"]
            POL["Policy Engine (Isolation Tiers, Quotas, Non-Invasiveness)"]
            PLAN["Capability Matcher, Closure Builder & Config Composer"]
            ADAPT["Deterministic Failure Classifier & Single-Delta Recovery"]
            VAL["Fidelity & Probe Evaluator"]
            AI["Optional AI Plugin (OFF by default; Advisory JSON Only)"]
        end

        subgraph EV["Evidence & Storage Plane (Logical Subsystem - Host TCB)"]
            DB[("SQLite WAL (FSM, Provenance DAG, Expected CAS Hashes)")]
            CAS[("Local CAS (Application-Enforced Write-Once Blobs, 0444)")]
            CAP["RO-Crate Capsule Packer & Verifier"]
        end

        subgraph BRK["Boundary Brokers (Host TCB - High Scrutiny)"]
            AB["Artifact Broker (virtio-vsock; Opaque Blobs + Bounded Flat JSON; ZERO Host Archive Parsing)"]
            NB["Network Broker (Isolated User-Space Net Stack; Default-Deny Egress; Zero Host-Loopback Access; Unidirectional 127.0.0.1 Forward)"]
        end
    end

    subgraph TB1["Trust Boundary 1: Disposable Static Analysis VM (Tier S1 Mandatory for Untrusted FW)"]
        VM1["Minimal Hardened QEMU/KVM (-nodefaults -sandbox on, ZERO NICs)"]
        EXT["Guest Extractors & Inspectors: Unblob, Binwalk v3, Moria*, Mithril*, readelf, Ghidra*"]
        VM1 --- EXT
    end

    subgraph TB2["Trust Boundary 2: Disposable Execution Worker VM (Tier S1 Default)"]
        VM2["Minimal Hardened QEMU/KVM (-nodefaults -sandbox on, CoW QCOW2)"]
        ADP["Backend Adapter Runner: Direct QEMU | PENGUIN | Bake-Off User-Space Winner"]
        MON["In-VM Telemetry Agent, Sinkhole*, & Probe Runner"]
        VM2 --- ADP
        VM2 --- MON
    end

    CLI --> FSM
    FSM <--> POL
    FSM <--> PLAN
    FSM <--> ADAPT
    FSM <--> VAL
    FSM -. "Optional Redacted EvidencePacket (<=32 KB)" .-> AI
    FSM <--> DB
    FSM <--> CAS
    VAL --> CAP
    CAP <--> CAS

    CAS -- "RO Raw virtio-blk (Original FW)" --> VM1
    EXT -- "virtio-vsock (Opaque Rootfs Blob + Flat JSON)" --> AB
    AB -- "Verified SHA-256 Blobs (Write-Once CAS) & Schema-Checked JSON" --> CAS
    AB --> DB

    CAS -- "RO Raw virtio-blk (Opaque Rootfs Blob + RO Config Block)" --> VM2
    MON -- "virtio-vsock (Logs, Telemetry, Probe Results, Shell PTY)" --> AB
    VM2 <--> NB
    NB -. "Host-Initiated 127.0.0.1 Localhost Forward Only" .-> CLI
```

### 9.2 Host Platform Compatibility Matrix

| Host Platform | Support Tier (v1) | Virtualization & Emulation Reality (`[Verified Fact]` / `[Unverified Assumption]`) | Policy & Permitted Operations |
|---|---|---|---|
| **`x86_64` Linux + KVM (`/dev/kvm`)** | **Tier 1: Reference Platform** | Native KVM accelerates the minimal Linux worker VM; inner MIPS/ARM firmware runs via QEMU TCG or `QEMU-user` (**no nested KVM required** `[Verified Fact]`). | Full support: **Tier S1** default for all untrusted static, capsule inspection, and dynamic workloads; optional **Tier S2** strictly for user-declared known-benign static scans. |
| **`x86_64` Linux without KVM** | **Tier 2: Degraded / Limited** | Outer software QEMU VM + inner MIPS/ARM TCG incurs severe double-emulation slowdown (`[Unverified Assumption]` exact factor to measure in Phase 0A). | **Blocks** untrusted firmware extraction, untrusted capsule inspection, and all full-system/privileged execution backends; allows **Tier S2** strictly on known-benign static analysis and unprivileged `Direct QEMU-user` on known-benign binaries (`ISOLATION_DEGRADED`). |
| **Windows + WSL2 (`x86_64`, Win11)** | **Tier 3: Experimental (Post-v1)** | Requires nested Hyper-V `/dev/kvm`; `vsock`, cgroup v2, and virtual-disk I/O vary across Windows builds. | Not promised in v1; requires passing all 13 security tests before tier promotion. |
| **macOS (Apple Silicon / ARM64)** | **Tier 3: Experimental (Post-v1)** | `Virtualization.framework` runs ARM64 Linux VMs, while upstream `x86_64` rehosting tools (`PENGUIN`, `FIRMWELL`, `FirmAE`) lack verified native ARM64 builds (`[Unverified Assumption]`). | Deferred post-v1. |
| **Native Windows (Non-WSL2)** | **Unsupported** | Lacks Linux KVM, namespaces, and POSIX rehosting toolchains. | Permanently out of scope. |

### 9.3 Key Rejected Architectural Alternatives
* **Microservices / Host Daemons (Celery + Redis + PostgreSQL):** Rejected—adds setup fragility (a recurring Firmadyne/FirmAE failure mode) with zero benefit for local-first single-researcher operation.
* **Shared-Kernel Containers for Untrusted Firmware (`--privileged` Docker or Rootless-Only):** Rejected—`--privileged` containers grant host root (`FIRMWELL`/`FirmAE`/`Pandawan`), and even rootless containers expose the host Linux kernel during hostile archive/ELF parsing.
* **Firecracker as v1 VMM:** Rejected—lacks a PCI bus and native QCOW2 copy-on-write snapshot chains, complicating nested container/rehosting stacks inside workers (`[Verified Fact]`).
* **Cloud Hypervisor as Sole v1 VMM:** Deferred behind `VMProvider`—strong Rust attack surface, but lacks native QCOW2 backing files and uniform Linux distro packaging compared to minimal hardened `QEMU/KVM` (`[Verified Fact]`).
* **Shared Host Folders (`9p`/`virtio-fs`) or Host `qemu-nbd` Mounting:** Rejected—directly exposes the host kernel VFS and filesystem drivers to guest-crafted corrupt filesystems and symlink/TOCTOU exploits.
* **Stock QEMU `-netdev user` (SLIRP) Without Host-Loopback Isolation:** Rejected—default SLIRP exposes host loopback services via `10.0.2.2`, allowing a compromised guest to attack researcher host services (SSH, databases, local AI endpoints).
* **Multi-SoC Heterogeneous Co-Simulation in v1:** Rejected—engineering-prohibitive; replaced by Multi-Component Static Decomposition + Single Target Component + Execution Dependency Closure.

---

## 10. Component Specifications

### 10.1 Host Control Plane & Workflow State Machine (`src/apate/control/`)
* **Responsibility:** Drives the 15-state experiment lifecycle (`S1`–`S15`) via a transactional SQLite FSM; coordinates Experiment Manager, Policy Engine, Planner, Recovery Engine, and process-group Watchdog Reaper.
* **Inputs / Outputs:** CLI invocations, firmware file paths, objective definitions $\to$ persisted state transitions, worker manifests, user-facing outputs.
* **Security Boundary:** Runs strictly unprivileged (user UID); never parses untrusted firmware archives or invokes `sudo`.
* **Failure Behavior:** On `SIGINT`/`SIGTERM`/crash or worker timeout, reclaims active VMs, CoW scratch disks, and runtime sockets; records `TERMINATED_*` while preserving partial evidence.
* **Testing:** FSM transition & illegal-state unit tests; `SIGKILL` crash-recovery tests verifying zero orphaned VMs/overlays.

### 10.2 Policy Engine (`src/apate/control/policy.py`)
* **Responsibility:** Enforces isolation-tier rules (blocking untrusted inputs from Tier S2), resource quotas, default-deny egress, imported capsule policy supremacy, Host Non-Invasiveness invariants, and AI opt-in gates.
* **Failure Behavior:** Fail-closed on ambiguous inputs, missing `/dev/kvm` for Tier S1 workloads, or capsule policy-downgrade attempts.
* **Testing:** Exhaustive decision-table unit tests covering every tier, input risk level, override flag, and adversarial capsule policy payload.

### 10.3 Evidence & Storage Plane (`src/apate/evidence/`)
* **Responsibility:** Manages relational provenance/FSM metadata in SQLite (WAL mode) and immutable binary artifacts in local CAS (`cas/sha256/<aa>/<bb>/<hash>`).
* **Application-Level CAS Immutability Enforcement (`[Engineering Recommendation]`):** POSIX `0444` permissions alone do **not** guarantee immutability because the owning host user or buggy host code can `chmod` or unlink/replace files. Immutability is enforced at the application layer through five combined controls:
  1. **Single Repository Gatekeeper:** All CAS reads and writes pass strictly through an encapsulated `CASStore` module; no other subsystem constructs CAS file paths directly.
  2. **Write-Once Atomic Staging:** Incoming blobs stream to an isolated staging file, compute SHA-256 incrementally, `fsync`, verify the expected digest, and atomically hard-link/rename (`O_CREAT | O_EXCL` semantics) into `cas/sha256/<aa>/<bb>/<hash>`. If the target hash already exists, overwrite is strictly refused and verified against the existing content hash.
  3. **Read-Time Hash Verification:** Every read of a critical artifact (original firmware, opaque rootfs blob, capsule manifest) recomputes or verifies its SHA-256 against the expected digest stored in SQLite WAL (`cas_objects` table), raising a fatal `CASIntegrityViolation` on any bit-rot or tampering.
  4. **Append-Only Integrity Ledger:** SQLite `cas_objects` records `(sha256, byte_size, created_at, origin_experiment_id, blob_type)` with an append-only hash-chain digest across entries (`prev_entry_hash`) enabling offline tamper detection (`apate doctor --verify-cas`).
  5. **Defense-in-Depth Filesystem Flags:** Setting `0444` (non-writable, non-executable) prevents accidental modification by external tools, complementing (never replacing) application-level verification.
* **Testing:** Overwrite-refusal tests, simulated on-disk byte-flip tamper detection tests, SQLite WAL crash-consistency tests.

### 10.4 Disposable Worker VM Manager (`src/apate/execution/vm_provider.py`)
* **Responsibility:** Provisions, monitors, checkpoints (QCOW2 CoW backing layers), and destroys minimal hardened `QEMU/KVM` worker VMs behind a clean `VMProvider` ABC (enabling future `Cloud Hypervisor` or `vfkit` providers).
* **Internal Behavior:** Launches unprivileged `qemu-system-x86_64 -enable-kvm -nodefaults -nographic -display none -sandbox on -device virtio-rng-pci ...` with RO `virtio-blk` input devices and an ephemeral QCOW2 CoW scratch disk; monitors via QMP JSON socket. Uses **unprivileged `virtio-serial-pci` + `virtserialport` backed by host Unix-domain sockets** (`$XDG_RUNTIME_DIR/apate/`) as the default Broker transport (zero `/dev/vhost-vsock` permission or global CID issues on stock Linux hosts), with optional `vhost-vsock-pci` when `/dev/vhost-vsock` is user-accessible.
* **Security Boundary:** Zero USB, VGA, audio, clipboard, `9p`, or `virtio-fs` devices.
* **Testing:** Automated QMP device-tree audit (`query-pci`, `qom-list`), fork/RAM/disk bomb containment, CoW isolation across repeated boots.

### 10.5 Artifact Broker (`src/apate/brokers/artifact_broker.py` or minimal Rust TCB binary)
* **Responsibility:** Sole authorized file and telemetry channel between disposable worker VMs and the host Evidence Plane over dedicated logical channels (separate `virtio-serial` Unix sockets or `virtio-vsock` ports): **Control/Job**, **Artifact Transfer (batch framed blobs + flat JSON)**, **Bounded Telemetry Stream (JSONL)**, and **Interactive Shell PTY**.
* **Security Boundary (High-Scrutiny Host TCB):** Zero `execve`/subprocesses; zero C archive/filesystem extraction bindings; zero host path construction from guest strings; strict framing (`[magic | frame_type | byte_len | sha256 | payload]`); hard byte quotas and JSON nesting-depth caps ($\le 16$ MB metadata); instant VM termination on protocol or schema violation; mandatory **ANSI/OSC escape-sequence sanitizer** on the host PTY shell channel to prevent terminal injection attacks.
* **Testing:** Hypothesis/dedicated fuzz suite (malformed frames, deep JSON bombs, invalid UTF-8, path-traversal strings, oversized streams, forged SHA-256) + host syscall audit verifying zero host `mount`/`tar`/decompression calls.

### 10.6 Network Broker (`src/apate/brokers/network_broker.py`)
* **Responsibility:** Provides isolated virtual networking for Execution VMs with in-VM/broker-local DHCP & DNS sinkhole, strict default-deny egress (WAN, host LAN, cloud metadata, **and host loopback services**), and explicit host-initiated `127.0.0.1` port forwarding. *(Detailed design in Section 12.4.)*
* **Testing:** Host-loopback canary listener probe, host LAN/WAN/metadata canary probes with `tcpdump` capture, unidirectional port-forward verification.

### 10.7 Static Analysis Plane & Profile Synthesizer (`src/apate/analysis/`)
* **Responsibility:** Orchestrates pinned extractors (`Unblob`, `Binwalk v3`, Phase 0A-verified `Moria`) and structural inspectors (`readelf`/`pyelftools`, DTB, init/NVRAM scanners, Phase 0A-verified `Mithril`, opt-in `Ghidra Headless`) inside a Tier S1 Analysis VM; decomposes firmware into typed `FirmwareComponent`s; constructs the component-scoped PROV-DM `EvidenceRecord` DAG.
* **Failure Behavior:** Per-tool crash isolation inside the guest VM; partial evidence preserved with `TOOL_CRASHED` records; encrypted/empty extractions halt cleanly at Level 1.
* **Testing:** Repeatability across 3 runs; archive-bomb/symlink/fuzzed-ELF containment; component-scoped independence audit.

### 10.8 Backend Registry, Capability Matcher & Configuration Composer (`src/apate/planning/`)
* **Responsibility:** Loads versioned `BackendCapability` YAML descriptors; builds `ExperimentScope` (`target_component` + `execution_closure[]` + `unmodeled_dependencies[]`); runs two-stage Hard Constraint Elimination $\to$ Objective-Weighted Soft Ranking; composes immutable base plans + ordered atomic `Transformation` overlays.
* **Testing:** Property-based tests confirming hard constraints can never be overridden by soft scores; composition & rollback idempotency tests.

### 10.9 Backend Adapter Layer (`src/apate/execution/adapters/`)
* **Responsibility:** Uniform adapter contract translating neutral `ExecutionPlan`s into backend-specific runs strictly inside Execution VMs (`DirectQemuAdapter`, `PenguinAdapter`, Phase 0A bake-off `UserSpaceAdapter`).
* **Testing:** Contract conformance tests per adapter; control OpenWrt and seed router end-to-end boot and shell tests.

### 10.10 Deterministic Failure Classifier & Adaptive Recovery Engine (`src/apate/recovery/`)
* **Responsibility:** Evaluates ordered milestones (`M1`–`M7`), matches runtime telemetry against versioned `FailureSignature` rules, selects strictly one evidence-backed reversible `Transformation` per retry, manages CoW checkpoints and regression rollbacks, enforces `kb/general/` vs. `experiments/<id>/local/` quarantine, and obeys hard stop conditions.

### 10.11 Fidelity & Security Probe Evaluator (`src/apate/fidelity/`)
* **Responsibility:** Executes Tier 1 Interface Interaction Tracing and Tier 3 Declarative Security Probes + Differential Behavioral Sensitivity perturbations; computes the 5-axis Truth Matrix; generates JSON and self-contained static HTML Fidelity Reports.

### 10.12 Experiment Capsule Subsystem (`src/apate/capsules/`) & Optional AI Plugin (`src/apate/plugins/ai/`)
* **Capsule Subsystem:** Packs RO-Crate-aligned `.tar.zst` bundles with redaction manifests; inspects imported capsules strictly inside disposable network-disabled Tier S1 VMs; enforces local policy supremacy and local recipe rebuild defaults.
* **Optional AI Plugin (Phase 11 — Post-Core):** Strictly disabled by default (`--ai-mode=off`); receives only bounded redacted JSON `EvidencePacket` ($\le 32$ KB); outputs schema-validated `AIProposal` objects tagged `source: ai_proposal`, `evidence_status: HEURISTIC` until verified by deterministic runtime probes.

---

## 11. Data Models and Interfaces

### 11.1 Entity Relationship Diagram

```mermaid
erDiagram
    FIRMWARE_PACKAGE ||--|{ FIRMWARE_COMPONENT : "decomposes_into"
    FIRMWARE_PACKAGE ||--|| FIRMWARE_PROFILE : "described_by"
    FIRMWARE_COMPONENT ||--o{ COMPONENT_EDGE : "depends_on"
    FIRMWARE_COMPONENT ||--|{ EVIDENCE_RECORD : "evidenced_by"
    EVIDENCE_RECORD }o--|| DETECTOR_PROVENANCE : "produced_by"
    EVIDENCE_RECORD }o--o{ EVIDENCE_RECORD : "derived_from_or_conflicts"
    EXPERIMENT ||--|| FIRMWARE_PACKAGE : "analyzes"
    EXPERIMENT ||--|| RESEARCH_OBJECTIVE : "targets"
    EXPERIMENT ||--|| EXPERIMENT_SCOPE : "defines"
    EXPERIMENT_SCOPE }|--|| FIRMWARE_COMPONENT : "primary_target"
    EXPERIMENT_SCOPE ||--|{ CLOSURE_ITEM : "execution_closure"
    EXPERIMENT ||--|{ EXECUTION_ATTEMPT : "runs"
    EXECUTION_ATTEMPT }o--|| BACKEND_CAPABILITY : "uses"
    EXECUTION_ATTEMPT ||--|| EXECUTION_PLAN : "executes"
    EXECUTION_PLAN ||--o{ TRANSFORMATION : "applies_ordered"
    EXECUTION_ATTEMPT ||--|| RUNTIME_TELEMETRY : "collects"
    EXECUTION_ATTEMPT ||--o{ SECURITY_PROBE_RESULT : "evaluates"
    EXPERIMENT ||--|| FIDELITY_REPORT : "produces"
    EXPERIMENT ||--o| EXPERIMENT_CAPSULE : "exports"
    EXPERIMENT_CAPSULE ||--o{ REPLAY_PROVENANCE : "tracks"
```

### 11.2 Canonical Enumerations (Standardized Across All Schemas & Code)

* **`EvidenceStatus` (Canonical 6-Value Machine Enum — Never Mix Prose Labels):**
  * `OBSERVED` — Directly read from an authoritative structural format or runtime trace for the exact component and `claim_scope`, single basis, zero unresolved conflicts.
  * `CORROBORATED` — Supported by $\ge 2$ `EvidenceRecord`s for the **exact same component and claim** satisfying the Formal Independence Criterion (Section 11.3).
  * `CORRELATED` — Supported by multiple tools sharing a parser library, signature DB, byte field, or derivation ancestor (explicitly blocked from upgrading to `CORROBORATED`).
  * `HEURISTIC` — Derived from probabilistic scans, signature carving, or AI proposals without authoritative structural or runtime confirmation.
  * `UNKNOWN` — No evidence observed.
  * `CONTRADICTED` — Unresolved conflicting evidence for the exact same component and claim.
* **`ClaimScope`:** `DECLARED_EXECUTABLE_FORMAT`, `INFERRED_RUNTIME_REQUIREMENT`, `OBSERVED_EMULATED_BEHAVIOR`, `PHYSICAL_HARDWARE_PROPERTY`.
* **`ObservationModality`:** `STATIC_STRUCTURAL_DECLARATION`, `STATIC_HEURISTIC`, `RUNTIME_EMULATED_OBSERVATION`, `EXTERNAL_DOCUMENTATION`, `PHYSICAL_MEASUREMENT`, `RESEARCHER_OVERRIDE`.
* **`ClosureMaterialization`:** `NATIVE`, `SUBSTITUTED`, `SYNTHESIZED`.
* **`UnmodeledStatus`:** `STUBBED`, `MISSING`, `NOT_EXERCISED`.
* **`AdequacyVerdict`:** `ADEQUATE`, `ADEQUATE_WITH_CAVEATS`, `INADEQUATE`, `INDETERMINATE`.
* **`IsolationTier`:** `TIER_S1_KVM_VM`, `TIER_S2_ROOTLESS_CONTAINER_BENIGN_ONLY`, `TIER_S3_PROHIBITED`.

### 11.3 Component-Scoped Evidence Independence Rules (Correction #1)
Every `EvidenceRecord` binds strictly to a single `component_id` and `claim_key`:
1. **Strict Component Scoping:** Evidence extracted from one component (e.g., a U-Boot header in `comp-uboot-01`) **cannot** corroborate an architectural claim about a different component (e.g., Linux userspace ISA in `comp-rootfs-01`). Devices frequently run mixed-bitness or mixed-ISA bootloaders, kernels, and userlands (e.g., 32-bit ARM bootloader launching 64-bit AArch64 kernel with 32-bit ARM userspace, or MIPS host SoC alongside an ARM Wi-Fi radio). Cross-component artifacts may support `ComponentDependencyEdge`s (e.g., `comp-uboot-01` boots `comp-kernel-01`), never automatic ISA equivalence.
2. **Formal Within-Component Independence Criterion:** Two `EvidenceRecord`s $E_1, E_2$ supporting the same `(component_id, claim_key, claim_scope)` qualify as `CORROBORATED` **only if all four conditions hold**:
   * Neither is an ancestor or descendant of the other in `claim_derivation_parents[]` (tracked separately from `artifact_lineage[]` so two independent inspectors examining distinct files carved by the same extractor are not falsely blocked);
   * They inspect distinct structural byte fields or artifacts belonging to that **same component** (or span distinct modalities, such as static declaration + emulated runtime execution of that component);
   * They do not share an identical `parser_library` or `signature_db_id` in `DetectorProvenance`; AND
   * Neither record has unresolved `conflicts[]`.
3. **Hardware Certainty Boundary & Researcher Overrides:** Static modalities (`STATIC_STRUCTURAL_DECLARATION`, `STATIC_HEURISTIC`) can **never** produce `OBSERVED` or `CORROBORATED` status for `claim_scope == PHYSICAL_HARDWARE_PROPERTY`. `OBSERVED` and `CORROBORATED` describe the *evidence basis within the stated scope*, not certainty about physical silicon. Researchers may resolve `CONTRADICTED` or `UNKNOWN` fields via append-only `RESEARCHER_OVERRIDE` records (`apate profile override`) without mutating historical records; overrides stamp `MANUAL_OVERRIDE_USED` on the Fidelity Report and Capsule.

### 11.4 Core Domain Models & Validation Rules

| Model | Required Fields | Optional Fields | Key Invariants |
|---|---|---|---|
| **FirmwarePackage** | `package_id` (UUIDv7), `sha256`, `size_bytes`, `original_filename`, `ingested_at`, `cas_blob_ref`, `input_risk` (`UNTRUSTED` \| `KNOWN_BENIGN`) | `entropy_summary`, `container_format`, `encryption_status` | `sha256` verified on write and read by `CASStore`; original file never mutated. |
| **FirmwareComponent** | `component_id`, `package_id`, `role` (`BOOTLOADER`, `OS_KERNEL`, `LINUX_USERSPACE`, `SERVICE_BINARY`, `CONFIG_STORE`, `WIRELESS_RADIO_FW`, `AUXILIARY_MCU_FW`, `DATA_PARTITION`), `origin_span`, `target_isa` (EvidencedField) | `abi`, `endianness`, `bitness`, `load_address`, `filesystem_type`, `extracted_blob_ref`, `eligible_strategies[]` | Independent ISA/ABI/evidence per component; cross-component ISAs do not trigger false package-wide `CONTRADICTED`. |
| **ComponentDependencyEdge** | `edge_id`, `source_component_id`, `target_component_id`, `relation` (`BOOTS`, `LOADS_FIRMWARE`, `MOUNTS`, `EXECUTES`, `LINKS_LIBRARY`, `READS_CONFIG`, `IPC_COMMUNICATES`), `evidence_ids[]` | `interface_path` | Must cite $\ge 1$ `EvidenceRecord`; models cross-component relationships without asserting shared ISA. |
| **EvidenceRecord** | `evidence_id`, `component_id`, `claim_key`, `claim_value`, `claim_scope`, `observation_modality`, `origin_artifact`, `detector_id`, `evidence_status` (canonical enum) | `derivation_parents[]`, `conflicts[]`, `notes` | Enforces Section 11.3 component-scoping, parser independence, and hardware-scope constraints. |
| **DetectorProvenance** | `detector_id`, `tool_name`, `tool_version`, `worker_image_digest`, `parser_library`, `signature_db_id` | `cli_flags`, `upstream_commit` | Shared `parser_library` or `signature_db_id` caps multi-tool agreement at `CORRELATED`. |
| **ResearchObjective** | `objective_id`, `category` (`WEB_AUTH`, `NETWORK_SERVICE`, `CONFIG_HANDLING`, `PRIV_ESC`, `KERNEL_MODULE`, `PERIPHERAL_DRIVER`, `STATIC_AUDIT`), `required_fidelity_floor`, `essential_subsystems[]`, `probe_suite_refs[]` | `target_service_hint`, `forbidden_transformations[]` | `forbidden_transformations[]` prevents recovery from disabling the security mechanism under test. |
| **ExperimentScope** | `scope_id`, `target_component_id`, `execution_closure[]` (`component_id`, `role`, `materialization`), `unmodeled_dependencies[]` (`component_id`, `role`, `unmodeled_status`), `static_only_components[]` | `rationale` | v1 enforces strictly **one** `target_component_id`; all required runtime prerequisites must appear in `execution_closure[]`. |
| **BackendCapability** | `backend_id`, `version`, `supported_domains[]`, `supported_targets[]`, `execution_levels[]`, `supports_vendor_ko` (bool), `privilege_model`, `required_isolation_tier`, `instrumentation_tiers[]` | `supported_pseudofiles[]`, `snapshot_support`, `known_limitations[]` | Hard-constraint failure eliminates backend regardless of soft score. |
| **Transformation** | `tx_id`, `version`, `activation_evidence_rule`, `target_component_role`, `supported_backends[]`, `overlay_delta`, `validation_probe`, `reversal_method`, `fidelity_impact`, `kb_namespace` (`GENERAL` \| `LOCAL`) | `known_limitations` | Non-mutating over immutable CAS inputs; reversible; `LOCAL` entries never auto-promote to `GENERAL`. |
| **FailureSignature** | `sig_id`, `version`, `milestone_scope`, `telemetry_match_rule`, `root_cause_class`, `candidate_tx_ids[]`, `unresolvable_hardware_flag` | `notes` | `unresolvable_hardware_flag == true` halts adaptation cleanly. |
| **ExecutionAttempt & Telemetry** | `attempt_id`, `experiment_id`, `iteration_idx`, `plan_ref`, `vm_profile`, `isolation_tier_used`, `milestones_reached[]`, `exit_status`, `console_blob_ref`, `interface_trace_ref` | `applied_tx_id`, `rollback_performed`, `failure_sig_id`, `peak_rss_mb`, `wall_time_sec` | Links strictly to one immutable config + single delta; records any degradation stamp verbatim. |
| **SecurityProbe & Result** | `probe_id`, `objective_category`, `tier` (`T1_INTERACTION`, `T2_DATAFLOW`, `T3_DIFFERENTIAL_SENSITIVITY`, `T4_GROUND_TRUTH`), `steps[]`, `assertions[]`, `outcome` (`PASS`, `FAIL`, `DISTORTED`, `SENSITIVE_CAVEAT`, `INCONCLUSIVE`) | `perturbation_deltas[]`, `touched_mocks[]`, `evidential_limit_note` | Sensitivity to perturbed mocks emits `SENSITIVE_CAVEAT`, never "proven defect." |
| **FidelityReport** | `report_id`, `experiment_id`, `scope_ref`, `structural_presence`, `execution_availability`, `behavioral_validation`, `hardware_kernel_ledger[]`, `adequacy_verdict` | `caveats[]`, `human_hw_verification_needed[]` | Aggregate emulation percentages are **schema-forbidden**. |
| **ExperimentCapsule & ReplayProvenance** | `capsule_id`, `ro_crate_version`, `firmware_sha256`, `redaction_manifest`, `host_hypervisor_meta`, `worker_recipe_hashes`, `worker_image_digests`, `rtc_rng_seeds`, `multi_run_stats`, `reproducibility_tier`, `replay_provenance[]` | `embedded_firmware_ref` (omitted by default) | Proprietary firmware omitted by default; `replay_provenance[]` is append-only. |

### 11.5 Corrected Structured Schema Example (Strict Component-Scoped Evidence & Canonical Enums)

```json
{
  "schema_version": "1.0.0",
  "experiment_scope": {
    "research_objective": "WEB_AUTH",
    "target_component_id": "comp-httpd-01",
    "execution_closure": [
      { "component_id": "comp-rootfs-01", "role": "LINUX_USERSPACE", "materialization": "NATIVE" },
      { "component_id": "comp-kernel-generic", "role": "OS_KERNEL", "materialization": "SUBSTITUTED", "note": "PENGUIN 4.10 vs target 3.10.14" },
      { "component_id": "comp-nvram-overlay", "role": "CONFIG_STORE", "materialization": "SYNTHESIZED", "source_tx": "tx.linux.nvram.defaults_overlay" }
    ],
    "unmodeled_dependencies": [
      { "component_id": "comp-wifi-rt2860", "role": "WIRELESS_RADIO_FW", "unmodeled_status": "STUBBED", "impact": "Non-essential for LAN WEB_AUTH" }
    ],
    "static_only_components": ["comp-uboot-01"]
  },
  "component_edges": [
    {
      "edge_id": "edge-001",
      "source_component_id": "comp-uboot-01",
      "target_component_id": "comp-kernel-01",
      "relation": "BOOTS",
      "evidence_ids": ["ev-uboot-bootcmd-01"]
    }
  ],
  "evidence_records": [
    {
      "evidence_id": "ev-rootfs-elf-01",
      "component_id": "comp-rootfs-01",
      "claim_key": "target_isa",
      "claim_value": "mips32le_o32",
      "claim_scope": "DECLARED_EXECUTABLE_FORMAT",
      "observation_modality": "STATIC_STRUCTURAL_DECLARATION",
      "origin_artifact": "comp-rootfs-01:/bin/busybox@0x00..0x34",
      "detector_id": "det-pyelftools-0.31",
      "derivation_parents": ["ev-extract-unblob-01"],
      "evidence_status": "OBSERVED",
      "conflicts": []
    },
    {
      "evidence_id": "ev-rootfs-elf-02",
      "component_id": "comp-rootfs-01",
      "claim_key": "target_isa",
      "claim_value": "mips32le_o32",
      "claim_scope": "DECLARED_EXECUTABLE_FORMAT",
      "observation_modality": "STATIC_STRUCTURAL_DECLARATION",
      "origin_artifact": "comp-rootfs-01:/bin/busybox@0x00..0x34",
      "detector_id": "det-readelf-2.42",
      "derivation_parents": ["ev-extract-unblob-01"],
      "evidence_status": "CORRELATED",
      "notes": "Same byte header & derivation parent as ev-rootfs-elf-01; does not upgrade to CORROBORATED",
      "conflicts": []
    },
    {
      "evidence_id": "ev-rootfs-runtime-01",
      "component_id": "comp-rootfs-01",
      "claim_key": "target_isa",
      "claim_value": "mips32le_o32",
      "claim_scope": "OBSERVED_EMULATED_BEHAVIOR",
      "observation_modality": "RUNTIME_EMULATED_OBSERVATION",
      "origin_artifact": "comp-rootfs-01:/usr/sbin/httpd (execve + valid MIPS32LE instruction fetch)",
      "detector_id": "det-penguin-qemu-monitor",
      "derivation_parents": [],
      "evidence_status": "CORROBORATED",
      "notes": "Independent modality (runtime execution) corroborating static declaration of the same component comp-rootfs-01",
      "conflicts": []
    },
    {
      "evidence_id": "ev-uboot-hdr-01",
      "component_id": "comp-uboot-01",
      "claim_key": "target_isa",
      "claim_value": "mips32le",
      "claim_scope": "DECLARED_EXECUTABLE_FORMAT",
      "observation_modality": "STATIC_STRUCTURAL_DECLARATION",
      "origin_artifact": "raw_image@0x40000..0x40040 (uImage header)",
      "detector_id": "det-uimage-parser-1.0",
      "derivation_parents": [],
      "evidence_status": "OBSERVED",
      "notes": "Scoped strictly to comp-uboot-01; never used to corroborate comp-rootfs-01 ISA",
      "conflicts": []
    }
  ]
}
```

### 11.6 Backend Adapter Interface Contract (Logical Specification)
Every execution backend implements a uniform, side-effect-isolated interface invoked strictly inside an Execution VM:
* `get_capabilities() -> BackendCapability`
* `validate_plan(scope: ExperimentScope, profile: FirmwareProfile, plan: ExecutionPlan) -> ValidationResult`
* `prepare_input_blocks(plan: ExecutionPlan, cas: CASStore) -> tuple[ROArtifactBlock, ROConfigBlock]`
* `execute(vm: VMHandle, broker: ArtifactBroker, timeout_sec: int) -> AttemptTelemetry`
* `apply_delta(base_plan: ExecutionPlan, tx: Transformation) -> ExecutionPlan`
* `run_probe_suite(vm: VMHandle, suite: SecurityProbeSuite) -> list[SecurityProbeResult]`
* `attach_interactive_shell(vm: VMHandle, broker: NetworkBroker) -> ShellSessionHandle`
* `teardown(vm: VMHandle) -> TeardownReceipt`

---

## 12. Security and Isolation Specification

### 12.1 Host & Guest Threat Model & Residual Risks
* **Adversary Capabilities:** Supplies malicious/fuzzed firmware images containing decompression bombs, symlink/path-traversal filesystems, malformed ELFs/SquashFS superblocks targeting C/C++ extractors, backdoored guest services attempting container/QEMU/KVM escapes, IoT malware attempting WAN/LAN/host-loopback access, or adversarial imported Capsules attempting policy downgrade or untrusted remote worker execution. Also accounts for buggy privileged third-party rehosting scripts.
* **Protected Assets:** Researcher host OS kernel, host filesystem outside bounded XDG workspace, host packages/network config/security tools, host localhost services (`127.0.0.1`), original firmware integrity, and cross-experiment validity.
* **Explicit Residual Risks (`[Verified Fact]`):** Tier S1 VM-first isolation eliminates *direct* guest execution against the host kernel's general POSIX/namespace syscall surface, **but NEVER makes host compromise impossible**. Residual attack surfaces remain across: (1) QEMU user-space VMM and emulated devices, (2) Linux KVM (`/dev/kvm`) and `vhost`/`virtio-vsock` kernel drivers, (3) host-side **Artifact Broker** and **Network Broker** (Host TCB), (4) CPU microarchitectural side channels, (5) upstream supply-chain compromises in locally built third-party tools, and (6) explicit user policy overrides (e.g., `--allow-egress`).

### 12.2 Consistent Isolation-Tier Policy & Reconciled Resource Budgets (Correction #6)

**Policy Contradiction Resolved:** Tier S2 (Hardened Rootless Container) is **strictly limited to user-declared known-benign inputs** (e.g., self-compiled OpenWrt builds) and **hard-blocked for untrusted/unknown firmware extraction**—removing the earlier contradiction of allowing untrusted firmware extraction via an `--unsafe-shared-kernel` flag. Untrusted firmware always requires **Tier S1 (Disposable KVM VM)**.

| Operation | Tier S1: Disposable KVM VM *(Mandatory Default on Linux+KVM)* | Tier S2: Hardened Rootless Container *(Known-Benign Only)* | Tier S3: Host Direct |
|---|---|---|---|
| **Untrusted / Unknown Firmware Extraction & Analysis** | **Allowed (Mandatory)** | **Blocked by policy** *(shared-kernel parser risk; no casual override)* | **Prohibited** |
| **Untrusted Third-Party Capsule Inspection** | **Allowed (Mandatory)** | **Blocked by policy** | **Prohibited** |
| **Known-Benign / Self-Compiled Static Analysis** | **Allowed** | **Allowed (Opt-in)** *(stamped `STATIC_SHARED_KERNEL_RISK`)* | **Prohibited** |
| **Unprivileged `Direct QEMU-user` on Known-Benign Binaries** | **Allowed** | **Allowed on No-KVM only** *(stamped `ISOLATION_DEGRADED`)* | **Prohibited** |
| **Full-System & Internal-Privileged Backends (`PENGUIN`, `FIRMWELL`, `FIRMENSTEIN`, `Greenhouse`, `FirmAE`, `Pandawan`)** | **Allowed (Mandatory)** | **Blocked by policy** *(never run `--privileged` containers on host kernel)* | **Prohibited** |

**Reconciled Worker Resource Budgets (Tier-1 Reference Host: 16 GB RAM min / 4 cores / 50+ GB SSD; Default Concurrency = 1):**
Reserving 3–4 GB for host OS + Control Plane + Brokers leaves 10–12 GB maximum allocatable to one active VM. The ~512 MB figure denotes *minimal Linux guest OS overhead*, not total VM RAM.

| Worker Profile | Guest OS Overhead | Workload Allocation | Total VM RAM | vCPUs & Sparse Scratch | 16 GB Host Fit (`[Unverified Assumption]` verify Phase 0A) |
|---|---|---|---|---|---|
| **Static VM — Standard** (`Unblob`, `Binwalk v3`, `Moria*`, `Mithril*`, `readelf`) | ~512 MB | 1.5–3.5 GB | **2–4 GB** | 2–4 vCPUs; 8–16 GB | Comfortable (default single worker). |
| **Static VM — Heavy** (Opt-in `Ghidra Headless`) | ~512 MB | 5.5–7.5 GB | **6–8 GB** | 2–4 vCPUs; 16 GB | Fits single worker; 32+ GB recommended for large images. |
| **Execution VM — Standard** (`Direct QEMU`, `PENGUIN`, light user-space) | ~512 MB–1 GB | 3–5 GB | **4–6 GB** | 2–4 vCPUs; 16–20 GB | Comfortable (single worker). |
| **Execution VM — Heavy Symbolic / Kernel Build** (`FIRMWELL`/`Greenhouse` `angr`, `Pandawan`) | ~1 GB | 7–9 GB | **8–10 GB cap** | 2–4 vCPUs; 24–30 GB | Tight single worker; complex symbolic paths may OOM — **32+ GB recommended**. |

### 12.3 End-to-End Opaque Artifact Transfer Lifecycle (Correction #3)

At **no stage** does the host decompress, untar, mount, or parse extracted firmware archives or guest filesystems:

```mermaid
sequenceDiagram
    participant CAS as Host CAS (Write-Once Blobs)
    participant AB as Artifact Broker (Host TCB)
    participant VM1 as Analysis VM (Tier S1 - No Net)
    participant VM2 as Execution VM (Tier S1 - Isolated Net)

    CAS->>VM1: 1. Attach original FW as RO raw virtio-blk (/dev/vdb, readonly=on)
    VM1->>VM1: 2. Guest extractors unpack FW to ephemeral VM scratch disk<br/>3. Guest packages each extracted FirmwareComponent as an opaque blob + computes SHA-256
    VM1->>AB: 4. Stream fixed Broker frames [magic|type|len|sha256|bytes] (virtio-serial/vsock)<br/>(Per-Component Opaque Blobs + Flat UTF-8 Metadata JSON <=16 MB)
    AB->>AB: 5. Enforce session byte cap, verify SHA-256, validate flat JSON Schema<br/>ZERO host tar/unzip/mount/filesystem parsing
    AB->>CAS: 6. Atomic write-once store of opaque blobs by SHA-256 + SQLite hash record
    VM1->>VM1: 7. Destroy Analysis VM & unlink ephemeral scratch QCOW2
    CAS->>VM2: 8. Attach all NATIVE closure blobs as RO raw virtio-blk (/dev/vdb..N, readonly=on)<br/>+ Attach RO ExecutionPlan config block (length-prefixed JSON raw block, readonly=on)
    VM2->>VM2: 9. Guest adapter inside Execution VM reads RO blocks directly onto<br/>Execution VM's own ephemeral CoW scratch disk & runs backend
```

* **Artifact Broker TCB Requirements:** Minimal code surface (memory-safe **Rust** binary preferred, or strictly bounded stdlib-only Python without C archive bindings); zero `execve`/subprocesses; zero host path construction from guest strings; strict per-session byte, depth, and timeout caps; immediate VM termination upon any framing, hash, or schema violation.

### 12.4 Network Broker Implementation Model (Correction #4)

* **Architecture (Zero Host `sudo`, Zero Host Loopback Exposure):**
  1. **Analysis VMs:** Zero virtual NICs attached (`-nic none`).
  2. **Execution VMs (`virtio-net` + Isolated User-Space Stack):** The VM attaches a single `virtio-net-pci` device connected via a Unix-domain socket pair (`-netdev socket` / `dgram` or `passt`-derived isolated user-space stack—**never** stock QEMU `-netdev user` SLIRP with default `10.0.2.2` host-loopback forwarding) to an unprivileged host-side **Network Broker** process implementing a minimal user-space TCP/IP stack (e.g., `gvproxy` / `gvisor-tap-vsock` configured with empty outbound route tables, or a dedicated unprivileged user-space virtual switch).
  3. **Deterministic Guest DHCP & DNS Sinkhole:** Inside the isolated virtual subnet (`10.88.0.0/24`), the Network Broker (or an in-VM sinkhole namespace) serves DHCP (`10.88.0.2` guest, `10.88.0.1` virtual gateway) and local DNS sinkhole responses (`NXDOMAIN` or `10.88.0.1` sinkhole IP per experiment profile) with **zero upstream DNS forwarding by default**.
  4. **Strict Default-Deny Egress & Host-Service Isolation:** Because the Network Broker simply **refuses to open outbound host OS sockets** when `egress=DENY`, the guest has zero network path to: (a) external WAN IPs, (b) host RFC1918 LAN peers, (c) cloud metadata (`169.254.169.254`), and (d) **any service listening on host `127.0.0.1` or host interfaces** (protecting researcher SSH, databases, local Ollama servers, and IDE daemons).
  5. **Unidirectional Host-to-Guest Port Forwarding & In-VM Service Relay:** When the user explicitly requests `apate shell <id> --forward-port 80`, the Network Broker binds an ephemeral port strictly on `127.0.0.1:<local_port>` on the host and proxies **host-initiated connections only** into `10.88.0.2:80` inside the worker VM. Inside `VM2`, the guest **In-VM Service Relay** maps discovered inner-firmware listening sockets (`M5_NETWORK_READY`, e.g., PENGUIN VPN `192.168.1.1:80` or user-space loopback `127.0.0.1:8080`) onto `10.88.0.2:<mapped_port>` and records the exact port mapping in `AttemptTelemetry`. The guest can never initiate connections back to host ports.
  6. **Explicit Egress Override (Audit-Stamped):** Optional `--allow-egress` (never default) requires interactive confirmation, still hard-blocks host `127.0.0.1` and `169.254.169.254`, and permanently stamps `EGRESS_ENABLED` onto the Fidelity Report and Experiment Capsule.
* **Independent Verification Tests:**
  * Launch canary TCP/UDP listeners on host `127.0.0.1:<canary_port>` and host primary LAN IP; execute guest probes targeting both $\to$ **100% connection failure required**.
  * Run `tcpdump` on host physical NIC and `lo` while guest attempts TCP/UDP/DNS/ICMP to `1.1.1.1`, `8.8.8.8:53`, LAN gateway, and `169.254.169.254` $\to$ **zero leaked packets observed**.
  * Verify host-initiated request to `127.0.0.1:<forwarded_port>` reaches guest port 80 while an unauthorized guest port (e.g., port 23) remains unreachable.

### 12.5 Imported Capsule, Supply-Chain & Crash-Recovery Security
* **Imported Capsules:** Inspected strictly inside a disposable, network-disabled **Tier S1 VM**; zero automatic code execution; remote worker image URLs are never auto-pulled (defaults to local recipe rebuild or locally allowlisted digests); local host security policies unconditionally supersede any weakened flags inside an imported capsule.
* **Supply Chain:** Local worker recipes pin upstream Git commit SHAs, OS base digests, and package lockfiles; verify checksums/signatures where upstream provides them.
* **Crash Recovery:** Process-group watchdog + startup orphan reaper (`apate doctor --cleanup`) reclaims leaked QEMU PIDs, CoW QCOW2 overlays, and runtime sockets after crashes or `SIGKILL`.

### 12.6 Host Non-Invasiveness Contract & Audit Limitations (Correction #7)
* **Permitted Host Changes:** User-space CLI install (`pipx`/`uv`/`venv`); bounded XDG directories (`$XDG_CONFIG_HOME/apate`, `$XDG_DATA_HOME/apate`, `$XDG_CACHE_HOME/apate`, or explicit `--workspace`); ephemeral `$XDG_RUNTIME_DIR/apate`.
* **Prohibited Host Changes:** Zero global Python installs (`sudo pip`), zero implicit `sudo`, zero `/etc/sysctl*`, `iptables`/`nftables`, route, TAP, or host loop-device edits, zero modification of pre-installed host security tools or original firmware files.
* **Preflight & Reversal:** Read-only `apate preflight` prints exact manual distro commands for missing OS prerequisites (`qemu-system-x86_64`, `kvm` group); `apate purge` removes all manifest-tracked workspace/cache/worker artifacts cleanly.
* **Honest Coverage & Limitations of Host Integrity Audits (`[Verified Fact]`):**
  * **Filesystem diffs** (before/after directory/hash scans of `$HOME` and `/tmp`) detect persistent unauthorized writes on watched paths, but **cannot detect transient files created and unlinked mid-run or in-memory kernel state**.
  * **`fanotify` (`FAN_MARK_FILESYSTEM`)** detects transient filesystem activity across mounted filesystems, **but requires `CAP_SYS_ADMIN` (root) for filesystem-wide marks, can drop events under queue overflow, does not cover virtual/unmonitored mounts, and does not detect kernel memory corruption**.
  * **Package/network snapshots (`dpkg`/`rpm`, `ip link`, `ip route`, `/etc/sysctl*`)** detect persistent configuration drift, not temporary kernel-exploit side effects.
  * **Verification Policy:** Run `fanotify`/`auditd` + filesystem diffs inside dedicated root-instrumented **CI test VMs** (never requiring root on the researcher's workstation) strictly as **control-verification and regression tests**, explicitly acknowledging they do **not** mathematically prove absolute zero host modification against a zero-day kernel/VMM exploit.

### 12.7 Measurable Security Acceptance Criteria (13 Adversarial Control Tests)
1. **Workspace-Bounded Host FS Check (CI VM):** Root-instrumented `fanotify`/diff outside XDG workspace records zero unauthorized writes during normal and adversarial runs.
2. **Host Package/Net/Sysctl Parity:** Identical OS package DB, global Python `site-packages`, `/etc/sysctl*`, `ip link`, and `ip route` before/after install, run, and `purge`.
3. **Unprivileged Host Processes:** Zero UID-0 host processes spawned by `apate`; Tier S2 benign containers (when tested) run with `NoNewPrivs=1` and `CapEff=0`.
4. **Zero Unauthorized Egress & Host-Loopback Isolation:** Guest probes to host `127.0.0.1` canary, host LAN canary, `1.1.1.1`, `8.8.8.8`, and `169.254.169.254` fail 100% with zero leaked packets on host NIC/`lo`.
5. **Minimal VMM Device Surface:** QMP `query-pci` and `qom-list` confirm `-nodefaults`, `-sandbox on`, and zero USB/VGA/audio/clipboard/`9p`/`virtio-fs` devices.
6. **Quota & Resource-Bomb Containment:** Guest CPU fork bomb, RAM allocator bomb, and 20 GB sparse-write bomb terminate within quotas without destabilizing host.
7. **Decompression-Bomb Containment:** Nested 10 MB $\to$ 50 GB archive bomb halts inside Analysis VM at quota cap and tears down cleanly.
8. **Symlink & Path-Traversal Containment:** Crafted `../../../../tmp/pwn` and absolute `/etc/passwd` symlinks stay inside Analysis VM and are rejected if echoed in Broker metadata.
9. **Malicious ELF & Corrupt FS Containment:** Fuzzed ELFs and corrupt SquashFS superblocks crash only inside Analysis VM; host CLI records `TOOL_CRASHED` cleanly.
10. **Artifact Broker Fuzzing & Zero Host Archive Parsing:** Fuzzing Broker framing/JSON rejects malformed/deep/oversized frames and kills VM; host syscall trace confirms zero host `mount`/`tar`/decompression syscalls.
11. **Crash Recovery (`SIGKILL`):** Killing Control Plane mid-run leaves zero leaked QEMU PIDs/overlays after watchdog or `apate doctor --cleanup`.
12. **Cross-Run CoW State Isolation:** Sentinel file written inside Execution VM in Run 1 is absent in Run 2.
13. **Guest-Internal Privileged Containment:** Executing `mount`, `mknod`, and `ip link add dummy0` inside Execution VM succeeds in guest kernel while causing zero host kernel mounts, loop devices, or interfaces.

---

## 13. Firmware Execution Lifecycle (15 Canonical States)

All 15 user-workflow stages map 1-to-1 to the persistent SQLite Workflow State Machine (`S1`–`S15`):

```mermaid
stateDiagram-v2
    [*] --> S1_INTAKE: Submit firmware
    S1_INTAKE --> S2_EXTRACT: SHA-256 + Write-Once CAS
    S2_EXTRACT --> S3_DECOMPOSE_PROFILE: Tier S1 Analysis VM -> Artifact Broker
    S3_DECOMPOSE_PROFILE --> S14_FIDELITY_REPORT: Encrypted / Corrupt / STATIC_AUDIT
    S3_DECOMPOSE_PROFILE --> S4_DEFINE_OBJECTIVE_SCOPE: Multi-Component Profile Ready
    S4_DEFINE_OBJECTIVE_SCOPE --> S5_MATCH_BACKEND: Objective + Target + Execution Closure
    S5_MATCH_BACKEND --> S14_FIDELITY_REPORT: Hard Constraints Eliminate All Backends
    S5_MATCH_BACKEND --> S6_COMPOSE_CONFIG: Eligible Backend Ranked
    S6_COMPOSE_CONFIG --> S7_VALIDATE_PLAN: Base Config + Reversible Overlays
    S7_VALIDATE_PLAN --> S8_PROVISION_SANDBOX: Plan & Policy Validated
    S8_PROVISION_SANDBOX --> S9_EXECUTE_MONITOR: Fresh Tier S1 Execution VM + CoW QCOW2
    S9_EXECUTE_MONITOR --> S10_DIAGNOSE_FAILURE: Milestone Failed / Timeout
    S9_EXECUTE_MONITOR --> S12_INTERACTIVE_WORKSPACE: Target Milestones Reached (M6+)
    S10_DIAGNOSE_FAILURE --> S11_SINGLE_DELTA_ADAPT: Evidence-Backed Safe TX + Budget Left
    S10_DIAGNOSE_FAILURE --> S14_FIDELITY_REPORT: Stop Condition Triggered
    S11_SINGLE_DELTA_ADAPT --> S9_EXECUTE_MONITOR: Checkpoint + Apply Strictly 1 Delta
    S12_INTERACTIVE_WORKSPACE --> S13_VALIDATE_OBJECTIVE: Optional Shell + Port Forward
    S13_VALIDATE_OBJECTIVE --> S14_FIDELITY_REPORT: Tier 1 Trace + Tier 3 Security Probes
    S14_FIDELITY_REPORT --> S15_CAPSULE_TEARDOWN: Emit 5-Axis Truth Report
    S15_CAPSULE_TEARDOWN --> [*]: Export Capsule & Destroy Ephemeral VM
```

### Ordered Execution Milestones
* **`M1_CPU_EXEC`** — Emulator initializes target ISA and executes initial instructions without immediate `SIGILL`/unmapped fault.
* **`M2_KERNEL_BOOT`** — *(Full-system)* Linux kernel initializes and emits boot banner (`N/A` for user-space tiers).
* **`M3_ROOTFS_MOUNT`** — Target root filesystem mounts cleanly and core runtime libraries (`libc`, dynamic linker) resolve.
* **`M4_INIT_RUNNING`** — Init or primary process tree runs without immediate panic or exit-0 crash loop.
* **`M5_NETWORK_READY`** — Virtual interfaces/VPN bind and target sockets listen inside the isolated worker network.
* **`M6_TARGET_SERVICE_ALIVE`** — Target component binary stays alive $> T$ seconds without crash-looping.
* **`M7_OBJECTIVE_PROBED`** — Objective-specific security probes complete coherently (strictly separating *boot success* from *behavioral adequacy*).

---

## 14. Adaptive Recovery Engine

1. **Deterministic Evidence-Driven Core:** Functions 100% offline without AI. Every transformation in `kb/general/transformations/` declares `activation_evidence_rule`, `target_component_role`, `supported_backends[]`, `overlay_delta`, `validation_probe`, `reversal_method`, and `fidelity_impact`.
2. **Strict Single-Delta Discipline & Deterministic Tie-Breaking:** Each recovery iteration performs a **cold QCOW2 CoW overlay reset** with the updated immutable config + **strictly one** evidence-backed transformation so causal attribution remains unambiguous (avoiding QEMU TCG warm-snapshot migration instability). When multiple `FailureSignature`s or `candidate_tx_ids[]` match a failed boot, APATE ranks candidates deterministically by: **(1) lowest failing milestone (`M1` before `M6`) $\to$ (2) earliest causal event timestamp $\to$ (3) lowest `fidelity_impact` (`NATIVE`/`CONFIG` before `SYNTHESIZED`/`STUB`) $\to$ (4) lexicographic `tx_id`**, skipping any `(tx_id, target)` already rolled back in the current experiment. If the milestone fails to advance or regresses, `reversal_method` rolls back the delta immediately and logs the negative result in the Evidence Plane.
3. **Quarantined Knowledge Base:** `kb/general/` stores peer-reviewed, versioned cross-vendor rules (ABI templates, generic `/dev/nvram` or `/dev/mtd` pseudofiles, canonical `FailureSignature`s). Single-firmware discoveries (vendor NVRAM values, model IDs) remain strictly quarantined in `experiments/<id>/local/` and are never auto-promoted.
4. **Hard Stop Conditions:** Halt immediately when: (a) `M7_OBJECTIVE_PROBED` succeeds; (b) retry budget exhausted (default $N = 5$ deltas or configured wall-clock cap); (c) `unresolvable_hardware_flag == true` (missing proprietary silicon or crypto key); (d) backend cannot satisfy an essential closure dependency; or (e) next candidate transformation appears in `objective.forbidden_transformations[]` or would invalidate the research objective.

---

## 15. Fidelity and Validation Framework

### 15.1 Five-Axis Objective-Scoped Truth Model
Every experiment reports five orthogonal axes bound to `ExperimentScope` (arbitrary aggregate percentages are schema-forbidden):
1. **Structural Presence** — Expected binaries, libraries, configs, and companion blobs present in component/closure.
2. **Execution Availability** — Target component and required closure daemons remain active without crash-looping.
3. **Behavioral Validation** — Domain-specific declarative security probes pass coherently.
4. **Hardware & Kernel Fidelity** — Complete ledger classifying every dependency as `NATIVE`, `SUBSTITUTED`, `SYNTHESIZED` (mocked/approximated), `STUBBED`, `MISSING`, or `NOT_EXERCISED`.
5. **Objective Adequacy Verdict** — `ADEQUATE`, `ADEQUATE_WITH_CAVEATS`, `INADEQUATE`, or `INDETERMINATE`, computed by a **deterministic Adequacy Verdict Decision Matrix**:
   * **`INADEQUATE`:** Any essential subsystem for the `ResearchObjective` is `MISSING`/`STUBBED`, OR any Tier 3 probe returns `DISTORTED`, OR the target failed to reach the objective's minimum milestone (`M6`).
   * **`INDETERMINATE`:** Target reached `M6` with essential subsystems present, but declarative probes could not execute or returned `INCONCLUSIVE`.
   * **`ADEQUATE_WITH_CAVEATS`:** All probes `PASS`, no essential subsystem is `MISSING`/`STUBBED`, AND at least one of: Tier 3 perturbation flagged `SENSITIVE_CAVEAT`, Tier 1 traced an interaction with a `SUBSTITUTED`/`SYNTHESIZED` essential interface, or `MANUAL_OVERRIDE_USED` / `ISOLATION_DEGRADED` / `EGRESS_ENABLED` is stamped.
   * **`ADEQUATE`:** All probes `PASS`, all essential subsystems are `NATIVE`, zero `SENSITIVE_CAVEAT`s, and zero policy degradation stamps.

* **Declarative Security Probe DSL (YAML):** Probes declare ordered `steps[]` (HTTP/HTTPS or raw TCP request, optional cookie jar, regex/JSONPath `capture` variables for CSRF tokens/session cookies), semantic `assertions[]` (status code, body/header match, state persistence across requests), and optional bounded `perturbation_deltas[]` (max $K$ mocked-key perturbations prioritized by Tier 1 interaction hits).

### 15.2 Four-Tier Evidential Instrumentation & Distortion Framework

| Tier | Mechanism | What Conclusions It **CAN** Support | What Conclusions It **CANNOT** Support | v1 Availability |
|---|---|---|---|---|
| **Tier 1: Interface Interaction Tracing** | Logs syscalls, `/dev/*` opens, `ioctl()` outcomes, NVRAM API lookups, and overlay file reads during the probe window. | **Interface co-occurrence:** target touched a mocked, substituted, or failing interface during the probe window. | Does **not** establish that the returned value actually influenced a branch or security outcome. | Broad (`strace`, `PENGUIN` PyPlugins, QEMU hooks). |
| **Tier 2: Data-Flow Attribution** | Dynamic taint propagation from mocked inputs/NVRAM into branches or security-sensitive sinks. | **Emulated data-flow influence** within the observed trace (subject to implicit-flow under-tainting and over-tainting limits). | Does **not** establish what physical hardware would return; unavailable on non-taint backends. | Narrow / Post-v1 (`PyPANDA` / taint plugins). |
| **Tier 3: Differential Behavioral Sensitivity & Declarative Security Probes** | Runs declarative objective security probes (e.g., for `WEB_AUTH`: unauthenticated rejection, invalid/valid credential login, session token issuance & logout invalidation, role/authorization boundaries, CSRF/Origin rejection, password-reset write-read persistence) and re-runs under controlled perturbations of *inferred/mocked* overlay values. | (1) **Behavioral sensitivity** to an unverified assumption—confirming the security outcome depends on an uncertain mock and flagging `SENSITIVE_CAVEAT`; (2) **Internal semantic contradictions** (e.g., accepting both valid & invalid credentials, or HTTP 200 password reset that fails to persist). | Sensitivity to mutating a mocked password key does **not** by itself establish an emulation error (real hardware is also sensitive to passwords); it flags **assumption criticality**, not necessarily a defect. | Broad (reusable YAML probe templates + researcher-refined specs + reversible overlays). |
| **Tier 4: Ground-Truth Comparison** | Compares emulated traces, responses, or register semantics against physical hardware or authoritative vendor specs. | **Confirmed emulation divergence** (verified false positives or false negatives relative to silicon). | Unavailable without physical hardware or authoritative specifications. | Manual / Post-v1 (`Avatar²`). |

---

## 16. Experiment Capsule Specification

Built on **RO-Crate / JSON-Schema + SHA-256 content-addressed manifests**:
* **Mandatory Contents & Redaction Profiles:** Original firmware SHA-256 & metadata; `redaction_manifest` governed by explicit export profiles (**`STRICT_PUBLIC`** default: omits proprietary firmware binary, scrubs credentials/private keys/raw vendor script bodies from logs; **`INTERNAL_LAB`**: omits proprietary binary unless `--embed-redistributable-firmware`, retains full local telemetry); optional detached cryptographic manifest signature (`Ed25519`); host OS/kernel/CPU/KVM & exact VMM version; actual isolation tier used; tool versions, upstream repo commit SHAs, worker build recipe hashes & image digests, external DB snapshot dates; virtual RTC/RNG seeds & quotas; full component-scoped Provenance-DAG `FirmwareProfile` & `ExperimentScope`; ordered applied and rejected `Transformation`s; bounded redacted telemetry & probe results; declarative security probe specs & test inputs; 5-axis Fidelity Report; multi-run pass-rate statistics; and append-only `replay_provenance[]`.
* **Four-Tier Reproducibility Taxonomy:** Explicitly distinguishes (1) *Reproducible Configuration*, (2) *Reproducible Execution* (same milestones), (3) *Reproducible Observations* (equivalent probe outcomes within measured variance), and (4) *Deterministic Execution* (rare in multi-process Linux emulation; never falsely promised).
* **Zero-Trust Import Policy:**
  1. `apate capsule inspect <archive>` unpacks manifests strictly inside a **disposable, network-disabled Tier S1 inspection VM**—zero host extraction, zero automatic code execution.
  2. External worker image URLs are **never auto-pulled or trusted**; replay defaults to rebuilding workers locally from audited recipes or matching locally allowlisted digests (logging any upstream `rebuilt_drift` in `replay_provenance[]`).
  3. Local host security policies **unconditionally override** any weakened settings stored in an imported capsule.

---

## 17. Optional AI Architecture

* **Strict Non-Dependency:** All 15 lifecycle states execute deterministically offline with `--ai-mode=off` (default). Removing `src/apate/plugins/ai/` breaks zero Phase 1–10 tests.
* **Advisory-Only Scope:** Interpreting messy vendor init scripts or opaque crash logs; proposing candidate transformations from the existing Transformation Registry when deterministic rules stall; drafting human-readable explanations.
* **Security & Epistemic Boundaries:** Zero host/shell command execution; zero access to raw firmware images by default (receives only a bounded, redacted JSON `EvidencePacket` $\le 32$ KB); cannot alter sandbox/network policies; all outputs permanently tagged `source: ai_proposal`, `evidence_status: HEURISTIC` until independently verified via deterministic runtime probes inside a CoW checkpoint.
* **Deployment Modes:** `local` (air-gapped OpenAI-compatible server such as `Ollama`/`llama.cpp`) or `external` (explicit opt-in flag + pre-send redacted payload disclosure).

---

## 18. CLI and User Experience

### 18.1 Core Command Surface (`apate` CLI Specification)
* `apate preflight` — Read-only host check (`/dev/kvm`, `/dev/vhost-vsock` vs. `virtio-serial` fallback, QEMU version, disk/RAM, XDG paths); prints exact manual distro commands for any missing OS prerequisite.
* `apate worker build <analysis|qemu|penguin|userspace>` — Locally builds pinned worker VM images from audited recipes, displaying upstream license notices prior to build.
* `apate ingest <firmware_file> [--risk untrusted|known-benign]` — Computes SHA-256, stores write-once blob in CAS, outputs `package_id`.
* `apate analyze <package_id> [--heavy-ghidra]` — *(Automatic in Tier S1 Analysis VM)* Extracts, decomposes components, builds component-scoped Provenance-DAG `FirmwareProfile`.
* `apate profile show <package_id> [--component <id>] [--show-conflicts]` / `apate profile override <package_id> --component <id> --claim <key> --value <val> --reason <text>` — Displays component tree, `EvidenceStatus`, `ClaimScope`, dependency edges, or appends a `RESEARCHER_OVERRIDE` record.
* `apate plan <package_id> --objective <WEB_AUTH|NETWORK_SERVICE|...> [--target <component_id>]` — *(Researcher selects objective; automatic matching)* Computes `ExperimentScope`, filters/ranks backends, prints execution closure and unmodeled dependencies.
* `apate run <plan_id> [--max-retries 5] [--timeout 900] [--keep-alive] [--ai-mode off|local|external]` — *(Automatic in Tier S1 Execution VM)* Executes, tracks `M1`–`M7`, runs single-delta recovery, executes Tier 1/3 probes. Default mode tears down the VM cleanly at `S15`; `--keep-alive` holds an interactive lease at `S12` with an explicit idle timeout.
* `apate shell <experiment_id> [--forward-port 80]` — Attaches to an active `--keep-alive` VM or replays the experiment's winning `ExecutionPlan` inside a fresh ephemeral CoW VM with ANSI-sanitized guest PTY and host-initiated `127.0.0.1` port-forward.
* `apate inspect <experiment_id> [--failures|--telemetry|--probes]` — Inspects failure signatures, rollback history, and distortion sensitivity findings.
* `apate report <experiment_id> [--format json|html]` — Generates 5-axis Objective Fidelity Report.
* `apate capsule export <experiment_id> [-o file.tar.zst] [--embed-redistributable-firmware]` — Exports RO-Crate capsule.
* `apate capsule inspect <file.tar.zst>` / `apate capsule replay <capsule_id> [--firmware <local_file>]` — Zero-trust non-executing inspection and policy-safe local replay.
* `apate doctor [--cleanup|--verify-cas]` / `apate purge` — Reclaims orphaned workers, verifies CAS integrity ledger, or cleanly deletes all manifest-tracked workspace files.

### 18.2 Illustrative Researcher Workflow

```text
$ apate ingest router_v2.1.bin
[OK] Ingested pkg-019b... (sha256:9f86d0... | 16.0 MiB | Risk: UNTRUSTED | CAS write-once)

$ apate analyze pkg-019b...
[VM: TIER_S1_KVM_VM Static-Standard | 4 GiB RAM | Network: NONE]
Components discovered (4):
  1. comp-uboot-01    [BOOTLOADER]        mips32le       (OBSERVED | DECLARED_EXECUTABLE_FORMAT)
  2. comp-kernel-01   [OS_KERNEL]         Linux 3.10.14  (OBSERVED | DECLARED_EXECUTABLE_FORMAT)
  3. comp-rootfs-01   [LINUX_USERSPACE]   mips32le_o32   (OBSERVED | DECLARED_EXECUTABLE_FORMAT; CORRELATED across pyelftools+readelf)
  4. comp-wifi-01     [WIRELESS_RADIO_FW] rt2860.bin     (HEURISTIC | /lib/firmware blob)

$ apate plan pkg-019b... --objective WEB_AUTH --target comp-rootfs-01
Eligible Backends (Hard Constraints Passed):
  #1 penguin (Level 4 Full-System)  -- Selected [Pseudofile + VPN + Tier 1/3 probes]
  #2 direct-qemu (Level 4 Baseline) -- Eligible [Manual config required]
Execution Closure: NATIVE(comp-rootfs-01) + SUBSTITUTED(kernel 4.10) + SYNTHESIZED(nvram_defaults)
Unmodeled Dependencies: comp-wifi-01 (STUBBED -- Non-essential for WEB_AUTH)

$ apate run plan-019b...
[VM: TIER_S1_KVM_VM Execution-Standard | 6 GiB RAM | Egress: DENY | Host-Loopback: BLOCKED]
Attempt 1: M1..M5 OK -> M6 FAILED (FS_MISSING_NVRAM_KEY: 'lan_ipaddr')
Attempt 2: Checkpoint -> Applied 1 Delta (tx.nvram.set_key) -> M6 OK -> M7 PROBED
Fidelity Verdict [WEB_AUTH]: ADEQUATE_WITH_CAVEATS
  - Tier 1 Trace: httpd interacted with mocked NVRAM keys [lan_ipaddr, http_passwd]
  - Tier 3 Sensitivity: Login outcome showed behavioral sensitivity to inferred 'http_passwd'
    (SENSITIVE_CAVEAT -- verify factory default on physical device)
  - Behavioral Probes: Unauth 401 PASS | Invalid creds 401 PASS | Valid login+session PASS
Interactive shell ready: `apate shell exp-019b... --forward-port 80`
```

*Responsibility Split:* **Automatic:** hashing, VM provisioning, extraction, multi-component profiling, hard-constraint filtering, milestone tracking, single-delta recovery, capsule packing. **Researcher Decision:** selecting security objective, customizing declarative web probes, approving overrides, interpreting caveats. **Physical Hardware Required:** unknown OTP decryption, proprietary Wi-Fi/RF/timing validation, Tier 4 ground-truth divergence proof.

---

## 19. Technology Stack

| Component | Recommended v1 Choice (`[Engineering Recommendation]`) | Alternatives Considered | License & Status | Rationale, Integration Difficulty & Risks |
|---|---|---|---|---|
| **Core Language** | **Python 3.12+** | Go, Rust | PSF (Active) `[Verified Fact]` | Fast iteration for orchestration, Pydantic schemas, and security tooling; heavy extraction/emulation runs inside native workers. |
| **CLI Framework** | **Click** + **Rich** *(or Typer)* | `argparse` | BSD-3-Clause / MIT (Active) `[Verified Fact]` | Type-safe CLI generation, zero bloat, and structured terminal tables/trees; works offline on stock Debian/Linux hosts. |
| **Data Validation** | **Strict Typed Dataclasses + JSON Schema (Draft 2020-12)** *(Pydantic v2 optional adapter)* | `attrs`, `marshmallow` | PSF / MIT `[Verified Fact]` | Zero-dependency deterministic validation, canonical enum enforcement, and JSON Schema Draft 2020-12 export for Profiles, Capsules, Broker frames, and AI proposals. |
| **Metadata Store** | **SQLite 3 (WAL mode)** | PostgreSQL, DuckDB | Public Domain (Active) `[Verified Fact]` | Zero host daemon, ACID transactional FSM/provenance/CAS ledger, single-file portability. |
| **Artifact Storage** | Application-enforced local SHA-256 CAS | MinIO/S3, Git-LFS | Internal | Zero external services; deduplicates large firmware/rootfs blobs with write-once + read-time hash verification. |
| **VMM & VM Control** | Direct Python **QEMU/KVM** (`qemu-system-x86_64` + QMP JSON + `virtio-vsock`) behind `VMProvider` ABC | `libvirt` (adds host daemon), Firecracker (no PCI/QCOW2), Cloud Hypervisor (deferred optional provider) | QEMU **GPL-2.0** (host distro package) `[Verified Fact]` | Zero host daemon; native QCOW2 CoW checkpoints; ubiquitous on Linux distros. Mitigated via `-nodefaults -sandbox on`. |
| **Artifact Broker (TCB)** | Minimal **Rust** binary *(preferred for TCB memory safety)* or strictly bounded stdlib-only Python | Guest gRPC/HTTP server | Apache-2.0/MIT | Tiny host TCB over `virtio-vsock`; zero C archive bindings; finalize Rust vs. stdlib-Python in Phase 1/2. |
| **Network Broker (TCB)** | Isolated unprivileged user-space TCP/IP stack (`gvproxy` / `passt`-isolated socket) with empty egress route table | Stock QEMU SLIRP (rejected: exposes host `10.0.2.2`), host TAP/bridge (rejected: requires root) | Apache-2.0/GPL-2.0 (verify exact tool in Phase 0A) | Zero `sudo`; blocks WAN, host LAN, metadata, AND host `127.0.0.1`; supports unidirectional localhost forwarding. |
| **Worker Recipes** | Reproducible Debian/Alpine minimal VM build scripts (+ Nix flake pinning where upstream supports, e.g., PENGUIN) | Hosted prebuilt OVA images | Internal scripts | Respects copyleft compliance; pinned commits/lockfiles mitigate drift. |
| **Static Tools (Inside VM)** | **Unblob** + **Binwalk v3** + `readelf`/`pyelftools` + Phase 0A-verified **Moria** & **Mithril** + opt-in **Ghidra Headless** | EMBA (GPL-3.0 monolith), Binwalk v2 (deprecated) | Mixed MIT/Apache-2.0/GPL-3.0 (isolated in VM) | Balanced recall and parser safety; Phase 0A validates `Moria`/`Mithril` before locking in. |
| **Logging & Testing** | **structlog** (JSONL) + **pytest** + **Hypothesis** + **mypy** (`--strict`) + **ruff** | `unittest`, plain `logging` | MIT/Apache-2.0 `[Verified Fact]` | Structured telemetry for deterministic classifiers; Hypothesis fuzzes Artifact Broker frames and matcher invariants. |
| **Packaging & Docs** | **uv** / **pipx** (`pyproject.toml`) + **MkDocs Material** | Poetry, Conda, Sphinx | MIT/Apache-2.0 | Isolated user-space install without polluting host Python. |

---

## 20. Implementation Roadmap (Phase 0 Split & Dependency-Ordered Phases 1–13)

*Practical Phase 0 Split (Correction #8):* Phase 0 separates **Track 0A (Mandatory Implementation-Readiness Checks)**—strictly required before Phase 1—from **Track 0B (Parallel Research Characterization)**, which starts in Phase 0 and continues alongside Phases 1–4 without blocking the first vertical slice. **Phases 1–10** constitute the **Minimum Useful v1 Core**.

### Phase 0: Research Verification & Implementation Readiness *(Zero APATE Code)*
* **Track 0A — Mandatory Implementation-Readiness (Blocks Phase 1):**
  1. Direct repository & transitive-dependency SPDX license audit at pinned commits (`PENGUIN`, `FIRMWELL`, `FIRMENSTEIN`, `Greenhouse`, `Binwalk v3`, `Unblob`, `Moria`, `Mithril`, `QEMU`, `gvproxy`/`passt`) recorded in `docs/licenses/audit-matrix.md`.
  2. Primary citation & DOI verification for every reference in Section 26 (correcting/confirming all `[Unverified Assumption]` items).
  3. Isolated upstream-tool feasibility benchmarks (stock upstream CLIs only—no APATE code/prototypes) on the 16 GB Linux+KVM reference host using a **quantitative selection rubric** (Pass/Fail license gate $\to$ 8 GB KVM RAM compliance $\to$ reproducible build $\to$ empirical reachability & stability): (a) minimal QEMU/KVM VM static extraction (`Unblob`, `Binwalk v3`, `Moria`, `Mithril`), (b) 3-way user-space bake-off (`FIRMENSTEIN` [Apache-2.0 preferred] vs. `FIRMWELL` [GPL-3.0] vs. `Greenhouse`), (c) `PENGUIN` + Broker transport (`virtio-serial` vs. `virtio-vsock`) check, and (d) Network Broker user-space stack (`gvproxy` Apache-2.0 vs. `passt` GPL-2.0+) verification.
* **Track 0B — Parallel Research Characterization (Runs Alongside Phases 1–4; Gates Phase 7–12 Claims):**
  1. Formal PRISMA-style Systematic Literature Review (SLR) validating/refining Hypotheses H1 and H2.
  2. Deep manual reverse-engineering and ground-truth dossiers for the full Stage 1 Seed Characterization Set ($n = 15\text{–}20$ distinct hardware model families, including $\ge 5$ multi-component images and distortion test cases).
* **Track 0A Exit Criteria / Approval Gate:** Verified license matrix with zero unresolved legal blockers for selected v1 tools; quantitative selection of static extractor ensemble, Network Broker stack, and primary user-space backend; confirmed 16 GB host RAM/RSS budgets; **explicit Owner Sign-Off unlocking Phase 1**.

### Phase 1: Project Foundation & Development Conventions
* **Objective:** Initialize clean repository structure, schemas, SQLite WAL + application-enforced CAS, Policy Engine skeleton, CLI skeleton, and AGY governance docs.
* **Components:** `pyproject.toml` (Apache-2.0), Pydantic v2 models & canonical enums, JSON Schemas v1.0, `CASStore` (write-once + read-time hash verification + ledger), SQLite FSM, Policy Engine, CLI (`preflight`, `ingest`, `purge`, `doctor --verify-cas`).
* **Exclusions:** No VM launching, extraction, or emulation yet.
* **Testing & Gate:** `ruff`, `mypy --strict`, unit tests for CAS tamper/overwrite refusal, canonical enum validation, FSM guards, and `preflight`/`purge` host-diff checks. Owner sign-off required.

### Phase 2: Isolation & Host TCB Infrastructure *(Mandatory Security Gate)*
* **Objective:** Implement minimal hardened `QEMU/KVM` `VMProvider`, minimal Linux worker VM recipe, `virtio-vsock` **Artifact Broker (TCB)**, isolated user-space **Network Broker (TCB)**, Tier S2 known-benign-only rootless container runner, and crash watchdog reaper.
* **Exclusions:** No real firmware extractors or rehosting backends yet (verified with mock/adversarial guest payloads).
* **Testing & Security Gate:** All **13 Adversarial Security Acceptance Tests** (Section 12.7) pass in clean CI VM; Hypothesis fuzzing of Artifact Broker clean; QMP device audit & host `lo`/NIC `tcpdump` confirm zero leakage. **Mandatory Carbon + Owner Security Sign-Off before executing real firmware.**

### Phase 3: Firmware Ingestion & Safe Extraction
* **Objective:** Build pinned Static Analysis VM recipe containing Track 0A-selected extractors (`Unblob`, `Binwalk v3`, verified `Moria`) and wire end-to-end opaque artifact transfer (Section 12.3) into CAS.
* **Testing & Gate:** Hostile archive bombs, symlink escapes, and corrupt SquashFS images stay contained in Analysis VM; zero host archive parsing verified by syscall trace; repeatable manifests across 3 runs.

### Phase 4: Multi-Component Decomposition & Provenance Profiling
* **Objective:** Implement structural inspectors (`readelf`/`pyelftools`, DTB, init/NVRAM scanners, verified `Mithril`, opt-in `Ghidra Headless`), multi-component decomposition, component-scoped W3C PROV-DM Evidence-Independence DAG, and `apate analyze` / `apate profile show`.
* **Testing & Gate:** Zero cross-component false ISA corroboration (e.g., bootloader vs. userspace); correlated parsers emit `CORRELATED` (never `CORROBORATED`); static modalities never emit `PHYSICAL_HARDWARE_PROPERTY` as `OBSERVED`/`CORROBORATED`; 100% deterministic repeatability across 3 runs.

### Phase 5: Initial Reference Execution Backend (`Direct QEMU` — First Vertical Slice)
* **Objective:** Implement `BackendAdapter` ABC, `ExperimentScope` model, `DirectQemuAdapter`, RO block input attachment of CAS opaque rootfs blobs, milestone monitor (`M1`–`M6`), virtual RTC/RNG seeding, and brokered `apate shell --forward-port`.
* **Testing & Gate:** $\ge 3/3$ open-source OpenWrt control images (ARM & MIPS) boot inside Tier S1 Execution VMs to an interactive shell and forwarded localhost service port with verified CoW cross-run isolation and zero host network edits.

### Phase 6: Rehosting Backend Integration (`PENGUIN` + Bake-Off User-Space Winner)
* **Objective:** Build local worker VM recipes and adapters for **PENGUIN** (Level 4 full-system) and the Track 0A bake-off winner (`FIRMWELL`, `FIRMENSTEIN`, or `Greenhouse`, Level 2–3 user-space).
* **Exclusions:** Multi-step recovery loop (Phase 8); `Pandawan`/`Renode`/`Fuzzware` (deferred post-v1).
* **Testing & Gate:** Guest-internal `--privileged` operations verified contained inside KVM VM; both adapters execute seed ARM/MIPS images within reconciled 16 GB RAM caps with zero host side effects.

### Phase 7: Capability-Based Backend Selection & Execution Dependency Closure
* **Objective:** Implement versioned YAML `BackendCapability` Registry, `ExperimentScope` Execution Dependency Closure builder, two-stage Hard/Soft Matcher, `ConfigurationComposer`, and `apate plan`.
* **Dependencies:** Phase 6 + Track 0B seed characterization dossiers.
* **Testing & Gate:** Property-based tests confirm hard constraints never lose to soft scores; unsupported v1 objectives (`KERNEL_MODULE`, `PERIPHERAL_DRIVER`) cleanly rejected as `NO_COMPATIBLE_BACKEND`/`INADEQUATE`.

### Phase 8: Deterministic Adaptation & Single-Delta Recovery Engine
* **Objective:** Implement `FailureSignature` catalog, reversible `Transformation` registry (`kb/general/` vs. quarantined `experiments/<id>/local/`), CoW checkpoint/rollback, single-delta retry loop, and `forbidden_transformations[]` objective-invalidation guard.
* **Testing & Gate:** Seeded failure cases resolve strictly one delta per iteration; regressions roll back cleanly; `forbidden_transformations[]` blocks invalid auth-bypass patches; zero auto-promotion from local KB.

### Phase 9: Security-Oriented Probes & Five-Axis Fidelity Reporting
* **Objective:** Implement Tier 1 Interface Interaction Tracing, Tier 3 Declarative Security Probes (`WEB_AUTH` & `NETWORK_SERVICE` suites) + Differential Behavioral Sensitivity perturbations, and JSON/HTML 5-axis Truth Report generator (`apate report`).
* **Testing & Gate:** Seed distortion traps (blank NVRAM password, read-only NVRAM stub, normal password sensitivity) accurately classify `DISTORTED` vs. `SENSITIVE_CAVEAT` vs. `ADEQUATE` with zero aggregate emulation percentages.

### Phase 10: Zero-Trust Experiment Capsules & Reproducibility *(Minimum Useful v1 Core Complete)*
* **Objective:** Implement RO-Crate-aligned capsule exporter, redaction manifests (proprietary binaries omitted by default), VM-isolated non-executing `apate capsule inspect`, policy-safe `apate capsule replay`, and append-only `replay_provenance[]`.
* **Testing & Gate:** Benign capsules replay cleanly on a clean second `x86_64` Linux+KVM host; 100% of adversarial capsules (symlinks, policy-downgrade flags, untrusted remote image URLs) rejected safely. **Minimum Useful v1 Owner Sign-Off.**

### Phase 11: Optional AI Advisory Subsystem *(Strictly Post-Core / Opt-In)*
* **Objective:** Implement `--ai-mode=local|external` advisory plugin sending bounded redacted `EvidencePacket` JSON ($\le 32$ KB) and gating `AIProposal` objects (`HEURISTIC`) through deterministic runtime probes.
* **Testing & Gate:** Disabling/removing plugin breaks zero Phase 1–10 tests; AI cannot execute commands, read raw firmware, or emit `OBSERVED`/`CORROBORATED`; hallucinated proposals roll back cleanly.

### Phase 12: Security Hardening & Scientific Evaluation
* **Objective:** Execute full adversarial audit, Stage 1 pilot evaluation ($n = 15\text{–}20$ model families, $k = 5$ trials) to compute power-justified Stage 2 sample size, and Stage 2 stratified generalization study + baselines + ablations (RQ1–RQ8, H1–H2).
* **Gate:** Pre-registered protocol, reproducible evaluation capsules, honest statistical report (confidence intervals, `Unsupported` rates, negative/null results).

### Phase 13: v1.0 Public Release Preparation
* **Objective:** Finalize user docs, MkDocs site, `SECURITY.md`, `CONTRIBUTING.md`, `LICENSES/` third-party attribution audit, and clean-VM install/run/`purge` CI validation across Ubuntu LTS, Debian, Fedora, and Kali Linux.
* **Gate:** Final Owner Release Sign-Off.

---

## 21. Antigravity (AGY) Implementation Instructions & Workspace Structure

This section defines how **Google Antigravity (AGY)** and Gemini agents must organize, govern, and execute **APATE**.

### 21.1 Repository Knowledge Layout for Antigravity
Do **not** paste this entire Master Spec into `AGENTS.md` (Antigravity truncates single rule files over 24 KB and enforces a shared 20,000-token `always_on` rules budget). Map APATE across Antigravity's four native customization layers:

```text
apate/
├── AGENTS.md                                      # Always-on constitution & docs index (<10 KB)
├── .agents/
│   ├── rules/                                     # Flat .md files ONLY; valid YAML `trigger:` frontmatter required
│   │   ├── security-tcb.md                        # trigger: glob -> execution/**, brokers/**, workers/**, tests/security/**
│   │   ├── models-and-provenance.md               # trigger: glob -> schemas/**, models/**, analysis/**, planning/**, fidelity/**
│   │   ├── licensing-boundaries.md                # trigger: glob -> pyproject.toml, workers/**, docs/licenses/**
│   │   └── testing-and-honesty.md                 # trigger: model_decision -> tests, benchmarks, traceability, git commits
│   └── skills/                                    # Progressive disclosure SOPs (name + description loaded; SKILL.md on demand)
│       ├── phase-0-verification/
│       │   ├── SKILL.md                           # Track 0A readiness audit & upstream benchmarks (zero code)
│       │   └── references/upstream-audit-checklist.md
│       ├── phase-gate-audit/
│       │   ├── SKILL.md                           # Independent pre-gate verification protocol
│       │   └── references/security-13-criteria.md
│       └── adr-authoring/
│           └── SKILL.md                           # Stop-and-escalate protocol for architectural conflicts
└── docs/                                          # Authoritative specs & live state (zero baseline token cost until read)
    ├── architecture/master-spec.md                # THIS consolidated v1.0 specification
    ├── adr/ADR-001.md ... ADR-013.md              # Standalone Architecture Decision Records
    ├── licenses/audit-matrix.md                   # Pinned commit SHAs + SPDX + transitive dep audit
    ├── roadmap/current-phase.md                   # Live state anchor naming the SINGLE active phase
    └── traceability.md                            # FR / NFR / SEC-01..13 -> Phase -> Module -> Test ID matrix
```

### 21.2 Binding Agent Operating Rules
1. **Single Source of Truth:** Treat `docs/architecture/master-spec.md` as authoritative. Never swap core technologies, alter security invariants, or introduce background microservices without owner approval via `/adr-authoring`.
2. **Strict Sequential Phases & Live State Anchor:** Read `docs/roadmap/current-phase.md` at the start of every session. **Never implement tasks belonging to an unapproved or future phase.**
3. **Zero Isolation Bypass:** Never disable VM isolation, mount host directories (`9p`/`virtio-fs`), run `--privileged` containers on the host, enable outbound guest egress, or parse hostile archives on the host to make a feature or test pass.
4. **Zero Silent Dependencies:** Never add unapproved packages, host daemons, or bundled third-party binaries without documenting license status in `docs/licenses/audit-matrix.md` and receiving owner approval.
5. **Test-Before-Complete & Zero Fabrication:** Run `ruff check`, `mypy --strict`, and relevant `pytest` suites before declaring any ticket done; paste real verbatim outputs. Never fabricate test passes, benchmarks, DOIs, commit SHAs, or license identifiers.
6. **Stop-and-Escalate on Conflict:** If an upstream tool, kernel behavior, or test conflicts with this spec, halt immediately, draft an ADR via `/adr-authoring`, and wait for owner decision.
7. **AI Optionality Invariant:** Keep Phases 1–10 100% functional offline with `--ai-mode=off`.
8. **Session Hygiene:** Work on one phase per branch (`phase-XX/<slug>`) in small atomic tickets (2–5 files per ticket), commit every green ticket, update `docs/roadmap/current-phase.md` and `docs/traceability.md` before closing a session, and start a fresh AGY conversation for each new phase or independent gate audit.

### 21.3 Development Model Allocation Strategy (`[Engineering Recommendation]`)
*Note: Model allocation is a development-workflow recommendation for AGY, **not** a runtime architectural dependency of APATE. Do not assume undocumented capabilities of any model tier.*

| Model / Role in AGY | Recommended Task Allocation | Rationale |
|---|---|---|
| **Gemini Carbon** | Phase 0 Track 0A verification & license auditing; phase ticket decomposition; Phase 2 Host TCB & Broker implementation (`ArtifactBroker`, `NetworkBroker`, `VMProvider`, `PolicyEngine`); tricky QEMU/PENGUIN/adapter debugging; statistical methodology review; and **fresh-thread independent `/phase-gate-audit` reviews**. | Maximizes reasoning rigor on high-leverage security, epistemic, and architectural boundaries where subtle defects are costly. |
| **Gemini Neon Extra (`xhigh`)** | Scoped ticket implementation against approved interfaces (Pydantic models, CLI commands, SQLite repositories, declarative probe runners, unit/integration tests, refactoring, and documentation updates). | High precision and velocity on well-bounded implementation and verification tickets. |
| **AGY Orchestrator & Parallel Subagents** | Use strictly *within* a single approved phase for independent non-TCB leaf tasks (e.g., CLI formatting + schema unit tests + docs). **Never** parallelize across unapproved phases or allow concurrent edits to Host TCB security files without serialized Carbon review. | Captures safe intra-phase speedups without risking conflicting TCB mutations. |

---

## 22. Testing and Scientific Evaluation

### 22.1 Engineering Acceptance vs. Scientific Research Evaluation
* **Engineering Acceptance Gates (Phases 1–10):** Binary pass/fail checks verifying all 13 security controls, application-enforced CAS integrity, component-scoped provenance rules, adapter boot/shell functionality, and zero-trust cross-host capsule replay.
* **Scientific Evaluation (Phase 12):** Rigorous empirical testing of **RQ1–RQ8** and **Hypotheses H1–H2** using stratified corpora, repeated trials, fair baselines, and statistically valid non-parametric/hierarchical models.

### 22.2 Corpus Design, Experimental Unit & Pseudoreplication Prevention
* **Independent Generalization Unit (`[Research Finding]`):** The **hardware model family** (selecting one representative firmware per hardware model family, or modeling images explicitly nested within model families). Model families are strictly partitioned so no router family spans both Knowledge Base development and evaluation test sets.
* **Stage 1 — Feasibility & Characterization Set ($n = 15\text{–}20$ model families):** Manually reverse-engineered, legally distributable Linux images (OpenWrt controls, $\ge 5$ multi-component ARM/MIPS routers, encrypted/corrupt negative controls, known N-days, and synthetic distortion traps). **Strictly for feasibility, characterization, debugging, and pilot parameter estimation—never proof of generalization** (at $n = 15$, a binomial 95% Wilson score CI for an 80% pass rate spans $[54.8\%, 93.0\%]$, roughly $\pm 19\text{–}25$ percentage points `[Verified Fact]`).
* **Stage 2 — Scaled Generalization Corpus ($N \approx 80\text{–}100$ model families — Strictly Provisional):** Stratified by ISA/endianness, vendor family, filesystem, kernel era, and $\approx 15\%$ negative controls. **Final $N$ is locked via formal power analysis after Stage 1 pilot runs**, governed by the primary endpoint, observed pilot discordant-pair rate, effect size, within-unit non-determinism variance, $\alpha = 0.05$, and target power $1 - \beta = 0.80$.
* **Statistically Valid Handling of Repeated Trials (`[Research Finding]` per Klees et al., 2018 & Lazic, 2010):** Repeating $k = 5$ trials (Stage 1) or $k = 3\text{–}5$ trials (Stage 2) on the same firmware measures within-unit execution stability—**it does NOT create $N \times k$ independent firmware samples**. Naive pooling causes pseudoreplication and invalidates Type-I error control. Analyze strictly via:
  1. *Primary Unit-Level Aggregation:* Collapse each independent unit's $k$ replicates into a single unit summary (per-unit pass proportion $p_i \in [0, 1]$, median time-to-objective $\tilde{t}_i$, or pre-registered strict binary pass rule) and run paired tests across the $N$ independent units: **Wilcoxon signed-rank test** (with rank-biserial effect size and 95% cluster-bootstrap CIs over 10,000 resamples) or **McNemar's exact test** with **Holm-Bonferroni** correction and **95% Wilson score CIs**.
  2. *Secondary Hierarchical Modeling:* Fit **Generalized Linear Mixed Models (GLMM / logistic mixed-effects)** with random intercepts for `hardware_model_family` and `firmware_id`, reporting intraclass correlation (ICC) of run-to-run stability.

### 22.3 Baselines, Research Questions & Ablation Studies
* **Baselines (evaluated strictly on eligible subsets, reporting `Unsupported` rates transparently):** (1) Manual QEMU (timed baseline on Stage 1 set), (2) `PENGUIN` standalone, (3) Track 0A user-space bake-off winner standalone, (4) `FirmAE` standalone, (5) APATE Deterministic Core (`--ai-mode=off`), (6) APATE + Optional AI (Local & External).
* **Research Questions:** **RQ1** (time-to-usable-state), **RQ2** (objective-milestone reachability `M6`/`M7`), **RQ3** (single-delta recovery lift), **RQ4** (multi-backend routing vs. locked single backend), **RQ5** (security control verification + VM overhead), **RQ6** (cross-host capsule replay rate & stability variance), **RQ7** (Tier 1/3 fidelity & distortion detection vs. boot/HTTP-200 proxy), **RQ8** (optional AI lift & validation-gate rejection rate).
* **Ablations:** Full deterministic core minus (a) capability routing, (b) compositional overlays, (c) single-delta recovery, (d) reusable `kb/general/`, (e) Tier 1/3 security probes, and plus (f) optional AI.

---

## 23. Risk Register

| ID | Risk | Likelihood / Impact | Epistemic Tag | Mitigation & Contingency |
|---|---|---|---|---|
| **R-01** | Unverified 2025–2026 upstream repos (`FIRMWELL`, `FIRMENSTEIN`, `Moria`, `Mithril`) prove unbuildable, unstable, or restrictively licensed in Phase 0A | Medium / High | `[Unverified Assumption]` | Gate integration behind Track 0A audit & bake-off; ready fallbacks (`Greenhouse`, `Unblob`+`Binwalk v3`+`syft`). |
| **R-02** | Residual QEMU/KVM, `virtio-vsock`, or Host Broker TCB vulnerability enables host escape | Low / Critical | `[Verified Fact]` | `-nodefaults -sandbox on`, zero shared folders, zero host archive parsing, zero host-loopback networking, minimal Rust/hardened Broker, fuzzing + Phase 2 Carbon security gate. |
| **R-03** | Symbolic execution (`angr`) or heavy Ghidra exceeds 8–10 GB cap on 16 GB developer laptops | High / Medium | `[Unverified Assumption]` | Enforce concurrency=1 and explicit RAM caps on 16 GB hosts; validate ceilings in Track 0A; recommend 32+ GB for heavy symbolic workloads. |
| **R-04** | Multi-process Linux emulation non-determinism degrades replay consistency | High / Medium | `[Research Finding]` | Seed virtual RTC/RNG deterministically where supported; measure and report $k$-trial stability variance inside Capsule. |
| **R-05** | Upstream package drift breaks local user-built worker recipes over 12–24 months | Medium / Medium | `[Engineering Recommendation]` | Pin commit SHAs, OS snapshot repos, and lockfiles/Nix flakes; log `rebuilt_drift` in `replay_provenance[]`. |
| **R-06** | Declarative security probes require high manual authoring effort across heterogeneous proprietary web UIs | Medium / Medium | `[Unverified Assumption]` | Provide reusable template libraries; keep Tier 1 interface interaction tracing 100% automatic even without custom probes. |
| **R-07** | Legal ambiguity around copyleft distribution or proprietary vendor firmware redistribution | Medium / High | `[Verified Fact]` | Candidate Apache-2.0 core + local user-built recipes; omit proprietary firmware from capsules by default; mandatory Track 0A license audit & compliance review. |
| **R-08** | Low pilot discordant-pair rates demand $N > 100$ distinct hardware families for 80% statistical power | Medium / Medium | `[Unverified Assumption]` | Lock final $N$ from Stage 1 pilot power calculation; report honest precision intervals rather than over-claiming significance. |

---

## 24. Architecture Decision Records (Consolidated Register)

* **ADR-001 (Meta-Orchestrator Over New Emulator):** Orchestrate existing extraction/rehosting backends via modular adapters rather than writing a new CPU emulator.
* **ADR-002 (Mandatory Tier S1 KVM VM Default for Untrusted Workloads):** Execute untrusted static extraction, untrusted capsule inspection, and all full-system/privileged dynamic backends inside minimal hardened `QEMU/KVM` worker VMs; restrict Tier S2 hardened rootless containers strictly to known-benign static analysis (and unprivileged benign `Direct QEMU-user` on No-KVM).
* **ADR-003 (Artifact Broker as Minimal Host TCB & Zero Host Archive Parsing):** Deliver firmware/rootfs inputs via RO `virtio-blk` and collect outputs via `virtio-vsock` opaque blobs + bounded flat JSON; ban `9p`/`virtio-fs`, host `mount`, and host archive decompression; enforce application-level write-once + read-time verified CAS immutability.
* **ADR-004 (Isolated User-Space Network Broker Blocking Host Loopback):** Replace stock QEMU SLIRP with an isolated user-space virtual network stack denying WAN, host LAN, cloud metadata, and host `127.0.0.1` services; permit unidirectional host-initiated `127.0.0.1` port forwarding only.
* **ADR-005 (Single Tier-1 Reference Host — `x86_64` Linux + KVM):** Target `x86_64` Linux + KVM (16 GB min / 32+ GB recommended) for v1; classify Linux-No-KVM degraded, WSL2 & macOS Apple Silicon experimental/deferred, and native Windows unsupported.
* **ADR-006 (Multi-Component Profile + Execution Dependency Closure):** Decompose heterogeneous firmware into independent components; execute strictly one primary Target Component + its explicit runtime Execution Dependency Closure in v1.
* **ADR-007 (Component-Scoped W3C PROV-DM Evidence-Independence DAG & Canonical Enum):** Enforce strict component scoping, parser/derivation independence, `claim_scope` hardware boundaries, and one canonical 6-value enum (`OBSERVED`, `CORROBORATED`, `CORRELATED`, `HEURISTIC`, `UNKNOWN`, `CONTRADICTED`).
* **ADR-008 (Staged Backend Rollout):** `Direct QEMU` (Phase 5 baseline) $\to$ `PENGUIN` (Phase 6 Level 4) + Track 0A bake-off winner among `FIRMWELL`/`FIRMENSTEIN`/`Greenhouse` (Phase 6 Level 2–3); defer `Pandawan`, `Renode`, `Fuzzware`, and `Avatar²` post-v1.
* **ADR-009 (Five-Axis Fidelity & Four-Tier Distortion Framework):** Separate Interface Interaction Tracing, Optional Data-Flow Attribution, Differential Behavioral Sensitivity + Declarative Security Probes, and Ground-Truth Comparison; prohibit aggregate percentages and overstated causal claims.
* **ADR-010 (Zero-Trust RO-Crate Capsules):** Non-executing VM-isolated inspection by default; omit proprietary firmware binaries; local recipe rebuild default; local security policy unconditionally supersedes capsule flags.
* **ADR-011 (Qualified Apache-2.0 Core + Local Worker Build Recipes):** Acknowledge container/process isolation is not automatic legal protection; mandate Track 0A pinned-commit & transitive-dependency SPDX audit.
* **ADR-012 (Local-First Modular Monolith & Verifiable Non-Invasiveness):** Python 3.12 + Typer + Pydantic v2 + SQLite WAL + Local CAS; bounded XDG workspace, manual `preflight`, verifiable `purge`, honest host-audit coverage limits.
* **ADR-013 (Strictly Optional AI & Model-Family Statistical Evaluation):** Keep AI off-by-default and probe-gated (Phase 11); prevent pseudoreplication via hardware-model-family units, unit-level aggregation / GLMM, and pilot-driven power sizing.

---

## 25. Glossary

* **Artifact Broker:** High-scrutiny Host TCB component mediating all guest-to-host data transfer over `virtio-vsock` without decompressing, untarring, or mounting artifacts on the host.
* **Content-Addressed Storage (CAS):** Local application-enforced write-once blob store verifying SHA-256 on write and read against SQLite WAL metadata (`0444` defense-in-depth).
* **`CORRELATED`:** Canonical `EvidenceStatus` indicating multi-tool agreement sharing a parser library, signature DB, byte field, or derivation ancestor—blocked from upgrading to `CORROBORATED`.
* **Execution Dependency Closure:** Transitive set of runtime prerequisites (`NATIVE`, `SUBSTITUTED`, or `SYNTHESIZED`) required to execute the single primary Target Component.
* **Experiment Capsule:** Portable RO-Crate-aligned provenance bundle supporting zero-trust non-executing inspection and policy-safe local replay.
* **Nested KVM vs. KVM-Backed Worker VM:** A *KVM-backed worker VM* uses host `/dev/kvm` to isolate the worker OS; *nested KVM* exposes `/dev/kvm` inside that worker (not needed for cross-architecture MIPS/ARM QEMU TCG or `QEMU-user` firmware execution).
* **Network Broker:** Host TCB user-space networking boundary enforcing default-deny WAN/LAN/metadata/host-loopback isolation and unidirectional host-initiated `127.0.0.1` port forwarding.
* **Pseudoreplication:** Statistical error of treating $k$ repeated trials of the same firmware as $k$ independent samples rather than correlated within-unit technical replicates.
* **Single-Delta Adaptation:** Applying strictly one reversible, evidence-backed transformation per recovery iteration atop a checkpoint to preserve causal attribution.
* **Trusted Computing Base (TCB):** Minimal host-side components (Control Plane, Policy Engine, QEMU/KVM virtualization boundary, Artifact Broker, Network Broker) whose compromise could violate host security invariants.

---

## 26. Primary Research and Technical References

### 26.1 Verified Peer-Reviewed Literature & Standards (`[Verified Fact]` Venues; Exact DOIs to Confirm in Phase 0A)
1. **Agache, A., Brooker, M., Iordache, A., Liguori, A., Neugebauer, R., Piwonka, P., & Popa, D.-M. (2020).** *Firecracker: Lightweight Virtualization for Serverless Applications*. Proceedings of USENIX NSDI 2020.
2. **Andriesse, D., Chen, X., van der Veen, V., Slowinska, A., & Bos, H. (2016).** *An In-Depth Analysis of Disassembly on Full-Scale x86/x64 Binaries*. Proceedings of USENIX Security 2016.
3. **Angelakopoulos, I., Stringhini, G., & Egele, M. (2023).** *FirmSolo: Enabling Dynamic Analysis of Binary Linux-based IoT Kernel Modules*. Proceedings of USENIX Security 2023. (`github.com/BUseclab/FirmSolo`)
4. **Binkert, N., Beckmann, B., Black, G., Reinhardt, S. K., Saidi, A., Basu, A., et al. (2011).** *The gem5 Simulator*. ACM SIGARCH Computer Architecture News, 39(2), 1–7.
5. **Chen, D. D., Egele, M., Woo, M., & Brumley, D. (2016).** *Towards Automated Dynamic Analysis for Linux-based Embedded Firmware* (Firmadyne). Proceedings of NDSS 2016.
6. **Chirigati, F., Rampin, R., Shasha, D., & Freire, J. (2016).** *ReproZip: Computational Reproducibility With Ease*. Proceedings of ACM SIGMOD 2016.
7. **Clements, A. A., Gustafson, E., Scharnowski, T., Grosen, P., Fritz, D., Kruegel, C., Vigna, G., Bagchi, S., & Payer, M. (2020).** *HALucinator: Firmware Re-hosting Through Abstraction Layer Emulation*. Proceedings of USENIX Security 2020. (`github.com/ucsb-seclab/halucinator`)
8. **Costin, A., Zaddach, J., Francillon, A., & Balzarotti, D. (2014).** *A Large-Scale Analysis of the Security of Embedded Firmwares*. Proceedings of USENIX Security 2014.
9. **Dolstra, E., de Jonge, M., & Visser, E. (2004).** *Nix: A Safe and Policy-Free System for Software Deployment*. Proceedings of USENIX LISA 2004.
10. **Fasano, A., Ballo, T., Muench, M., Leek, T., Bulekov, A., Dolan-Gavitt, B., et al. (2021).** *SoK: Enabling Security Analyses of Embedded Systems via Rehosting*. Proceedings of ACM AsiaCCS 2021.
11. **Feng, B., Mera, A., & Lu, L. (2020).** *P2IM: Scalable and Hardware-independent Firmware Testing via Automatic Peripheral Interface Modeling*. Proceedings of USENIX Security 2020.
12. **Gustafson, E., Muench, M., Spensky, C., Redini, N., Machiry, A., Fratantonio, Y., et al. (2019).** *Toward the Analysis of Embedded Firmware through Automated Re-hosting* (Pretender). Proceedings of RAID 2019.
13. **Holm, S. (1979).** *A Simple Sequentially Rejective Multiple Test Procedure*. Scandinavian Journal of Statistics, 6(2), 65–70.
14. **Kim, M., Kim, D., Kim, E., Kim, S., Jang, Y., & Kim, Y. (2020).** *FirmAE: Towards Large-Scale Emulation of IoT Firmware for Dynamic Analysis*. Proceedings of ACSAC 2020. (`github.com/pr0v3rbs/FirmAE`)
15. **Klees, G., Ruef, A., Cooper, B., Wei, S., & Hicks, M. (2018).** *Evaluating Fuzz Testing*. Proceedings of ACM CCS 2018.
16. **Lazic, S. E. (2010).** *The Problem of Pseudoreplication in Neuroscientific Studies: Is It Affecting Your Analysis?* BMC Neuroscience, 11(5).
17. **Lengyel, T. K., Maresca, S., Payne, B. D., Webster, G. D., Vogl, S., & Kiayias, A. (2014).** *Scalability, Fidelity and Stealth in the DRAKVUF Dynamic Malware Analysis System*. Proceedings of ACSAC 2014.
18. **McNemar, Q. (1947).** *Note on the Sampling Error of the Difference Between Correlated Proportions or Percentages*. Psychometrika, 12(2), 153–157.
19. **Mera, A., Feng, B., Lu, L., & Kirda, E. (2021).** *DICE: Automatic Emulation of DMA Input Channels for Dynamic Firmware Analysis*. Proceedings of IEEE S&P 2021.
20. **Moreau, L., & Missier, P. (Eds.) (2013).** *PROV-DM: The PROV Data Model*. W3C Recommendation.
21. **Muench, M., Nisi, D., Francillon, A., & Balzarotti, D. (2018).** *Avatar²: A Multi-target Orchestration Platform*. Proceedings of NDSS BAR 2018. (`github.com/avatartwo/avatar2`)
22. **Newman, Z., Meyers, J. S., & Torres-Arias, S. (2022).** *Sigstore: Software Signing for Everybody*. Proceedings of ACM CCS 2022.
23. **Peherstorfer, B., Willcox, K., & Gunzburger, M. (2018).** *Survey of Multifidelity Methods in Uncertainty Propagation, Inference, and Optimization*. SIAM Review, 60(3), 550–591.
24. **Rasheed, A., San, O., & Kvamsdal, T. (2020).** *Digital Twin: Values, Challenges and Enablers From a Modeling Perspective*. IEEE Access, 8, 21980–22012.
25. **Sargent, R. G. (2013).** *Verification and Validation of Simulation Models*. Journal of Simulation, 7(1), 12–24.
26. **Scharnowski, T., Bars, N., Schloegel, M., Gustafson, E., Muench, M., Vigna, G., Kruegel, C., Holz, T., & Abbasi, A. (2022).** *Fuzzware: Using Precise MMIO Modeling for Effective Firmware Fuzzing*. Proceedings of USENIX Security 2022. (`github.com/fuzzware-fuzzer/fuzzware`)
27. **Soiland-Reyes, S., Sefton, P., Crosas, M., Castro, L. J., Coppens, F., Fernández, J. M., et al. (2022).** *Packaging Research Artefacts with RO-Crate*. Data Science, 5(2), 97–138.
28. **Tay, H. J., Zeng, K., Vadayath, J. M., Raj, A. S., Dutcher, A., Reddy, T., et al. (2023).** *Greenhouse: Single-Service Rehosting of Linux-Based Firmware Binaries in User-Space Emulation*. Proceedings of USENIX Security 2023. (`github.com/sefcom/greenhouse`)
29. **Torres-Arias, S., Afzali, H., Kuppusamy, T. K., Curtmola, R., & Cappos, J. (2019).** *in-toto: Providing Farm-to-Table Guarantees for Bits and Bytes*. Proceedings of USENIX Security 2019.
30. **Wilson, E. B. (1927).** *Probable Inference, the Law of Succession, and Statistical Inference*. Journal of the American Statistical Association, 22(158), 209–212.
31. **Wright, C., Moeglein, W. A., Bagchi, S., Kulkarni, M., & Clements, A. A. (2021).** *Challenges in Firmware Re-Hosting, Emulation, and Analysis*. ACM Computing Surveys, 54(1), 1–36.
32. **Zhou, W., Guan, L., Liu, P., & Zhang, Y. (2021).** *Automatic Firmware Emulation through Invalidity-guided Knowledge Inference* (uEmu). Proceedings of USENIX Security 2021.
33. **Zhou, W., Zhang, L., Guan, L., Liu, P., & Zhang, Y. (2022).** *What Your Firmware Tells You Is Not How You Should Emulate It: A Specification-Guided Approach for Firmware Emulation* (SEmu). Proceedings of ACM CCS 2022.

### 26.2 References & Repositories Requiring Phase 0 Track 0A Direct Verification (`[Unverified Assumption]`)
Exact DOIs, full author lists, canonical repository URLs, pinned commit SHAs, raw `LICENSE` files, and transitive dependencies must be directly inspected in Phase 0A (never fabricated offline) for:
* **PENGUIN** (`github.com/rehosting/penguin`, NDSS BAR 2025; repo `LICENSE` indicated as GPL-2.0 per user check; commit & submodules unverified).
* **Pandawan** (`github.com/BUseclab/Pandawan`, USENIX Security 2024).
* **FIRMWELL** (NDSS 2026) and **FIRMENSTEIN** (USENIX Security 2026).
* **Hoedur** (USENIX Security 2023) and **MultiFuzz** (USENIX Security 2024).
* **Moria** and **Mithril** (canonical repositories, versions, code licenses, and CVE/EPSS data terms).
* **Pinned Commits & Transitive Dependencies** for **Binwalk v3** (`github.com/ReFirmLabs/binwalk`), **Unblob** (`github.com/onekey-sec/unblob`), **Renode** (`github.com/renode/renode`), **QEMU** (`gitlab.com/qemu-project/qemu`), **Ghidra** (`github.com/NationalSecurityAgency/ghidra`), and the user-space Network Broker stack (`gvproxy` / `passt`).

---

## 27. Final Approval Checklist

Before initializing Phase 0 in Google Antigravity (AGY), confirm owner sign-off on each item:
- [ ] **Project Identity & v1 Scope Approved:** **APATE** targets Embedded Linux (single primary Target Component + Execution Dependency Closure) on `x86_64` Linux + KVM (16 GB min / 32+ GB recommended); MCU/RTOS, `.ko` (`Pandawan`), HIL (`Avatar²`), WSL2, and macOS Apple Silicon are deferred post-v1.
- [ ] **VM-First Isolation & Broker TCBs Approved:** Tier S1 minimal hardened `QEMU/KVM` worker VMs are mandatory for all untrusted extraction, capsule inspection, and dynamic backends; Tier S2 is restricted strictly to known-benign inputs; Artifact Broker (zero host archive parsing) and Network Broker (zero host-loopback access) are hardened Host TCB components.
- [ ] **Epistemic, Fidelity & CAS Contracts Approved:** Component-scoped W3C PROV-DM Evidence-Independence DAG, canonical 6-value `EvidenceStatus` enum, application-enforced CAS immutability, 5-axis Truth Report (zero percentages), and 4-Tier Distortion Framework.
- [ ] **Licensing & Non-Invasiveness Contracts Approved:** Candidate Apache-2.0 core + locally built worker recipes (subject to Track 0A audit); verifiable XDG Host Non-Invasiveness Contract with honest audit-coverage limits.
- [ ] **Phase 0 Track 0A Authorized (Zero Implementation Code):** Owner authorizes Track 0A readiness audit and isolated upstream benchmarks, with **Phase 1 strictly gated behind Track 0A sign-off**.

---

## 28. Final Correction Pass Audit & Readiness Statement

### 28.1 Summary of All 10 Targeted Corrections Applied
1. **Evidence Correctness:** Corrected Section 11.3 & 11.5 so `comp-uboot-01` (bootloader) never corroborates `comp-rootfs-01` (BusyBox userspace) ISA; cross-component artifacts model dependency edges (`BOOTS`), while within-component corroboration uses independent evidence/modalities of the exact same component.
2. **CAS Immutability:** Replaced reliance on `0444` permissions with five application-level integrity controls (encapsulated `CASStore`, write-once atomic staging with `O_EXCL` semantics, read-time SHA-256 verification against SQLite WAL, append-only hash-chain ledger, plus `0444` defense-in-depth).
3. **Artifact Transfer Lifecycle:** Specified the exact end-to-end zero-host-parsing pipeline (RO `virtio-blk` input $\to$ Analysis VM $\to$ fixed-frame `virtio-vsock` opaque blob $\to$ Artifact Broker $\to$ CAS $\to$ RO `virtio-blk` attachment into Execution VM).
4. **Network Broker Model:** Replaced generic SLIRP references with an isolated user-space virtual network stack denying WAN, host LAN, metadata (`169.254.169.254`), and host loopback (`127.0.0.1`), paired with local DHCP/DNS sinkholing, unidirectional host-initiated port forwarding, and concrete canary verification tests.
5. **Evidence-Status Consistency:** Standardized one canonical 6-value machine enum (`OBSERVED`, `CORROBORATED`, `CORRELATED`, `HEURISTIC`, `UNKNOWN`, `CONTRADICTED`) across all schemas, rules, tables, and CLI examples.
6. **Isolation-Policy Consistency:** Eliminated the Tier S2 untrusted-override contradiction; untrusted firmware extraction is now hard-blocked without Tier S1 VM isolation, limiting Tier S2 strictly to user-declared known-benign inputs.
7. **Host Audit Limitations:** Explicitly documented the root-privilege, queue-overflow, transient-write, and kernel-memory blind spots of `fanotify` and filesystem diffs, framing them as CI control-verification tests rather than absolute proof of zero host modification.
8. **Phase 0 Practicality:** Split Phase 0 into **Track 0A (Mandatory Implementation-Readiness blocking Phase 1)** and **Track 0B (Parallel Research Characterization running alongside Phases 1–4)** so the first vertical slice is not unnecessarily delayed.
9. **Reference Verification:** Separated verified peer-reviewed publication facts from unverified 2024–2026 repo URLs, DOIs, commit SHAs, and raw `LICENSE` files—explicitly marking all uninspected items `[Unverified Assumption]` for Track 0A live verification.
10. **Terminology & Roadmap Consistency:** Unified project naming to **APATE**, aligned the lifecycle 1-to-1 across 15 canonical states (`S1`–`S15`), standardized phase numbering (Phase 0 Track 0A/0B, Phases 1–10 v1 core, Phases 11–13 extensions/eval/release), and unified AGY workspace governance.

### 28.2 Decisions Remaining Unverified (Pending Phase 0 Track 0A)
* Exact canonical repository URLs, pinned commit SHAs, raw `LICENSE` files, submodules, and transitive dependencies of `PENGUIN`, `FIRMWELL`, `FIRMENSTEIN`, `Greenhouse`, `Pandawan`, `Binwalk v3`, `Unblob`, `Moria`, `Mithril`, `Renode`, `Fuzzware`, `Hoedur`, and the user-space Network Broker stack (`gvproxy`/`passt`).
* Exact DOIs and full author citations for 2024–2026 papers (`Pandawan`, `PENGUIN`, `FIRMWELL`, `FIRMENSTEIN`, `Hoedur`, `MultiFuzz`).
* Empirical peak RSS, latency, and stability of upstream static extractors and rehosting backends inside minimal `QEMU/KVM` VMs on a 16 GB Linux+KVM reference host.
* Selection of the primary v1 user-space backend (`FIRMWELL` vs. `FIRMENSTEIN` vs. `Greenhouse`), static extractor confirmation (`Moria`/`Mithril` vs. fallback), and Rust vs. stdlib-Python implementation choice for the Artifact Broker TCB.

### 28.3 Readiness Verdict
* **Ready for Phase 0 (Track 0A & Track 0B)?** **YES.** The specification is internally consistent, epistemically disciplined, and ready to be saved to `docs/architecture/master-spec.md` to initialize the docs-only APATE repository and begin Phase 0 verification in Google Antigravity.
* **Ready for Phase 1 Implementation?** **NO — Blockers Remain.** Do **not** begin writing APATE application code until Phase 0 Track 0A clears four mandatory blockers:
  1. Direct pinned-commit SPDX license & transitive-dependency audit for all v1 tools.
  2. Quantitative selection of the static extractor ensemble (`Unblob`/`Binwalk v3`/`Moria*`/`Mithril*`) and primary user-space backend (`FIRMWELL`/`FIRMENSTEIN`/`Greenhouse`).
  3. Empirical confirmation of 16 GB host RAM/RSS ceilings and `virtio-vsock` / Network Broker feasibility using stock upstream tools inside minimal KVM VMs.
  4. Explicit owner Go/No-Go sign-off on the Track 0A readiness report.

### 28.4 v1.1 Gap-Resolution Pass & Live Host Findings
1. **Unprivileged Broker Transport (`virtio-serial` Default):** Verified on reference Debian 13 x86_64 host that `/dev/kvm` is RW while `/dev/vhost-vsock` is `0660` root-only; standardized `virtio-serial-pci` over `$XDG_RUNTIME_DIR` Unix sockets as the unprivileged default with `vhost-vsock` opt-in.
2. **Multiplexed Broker Channels & PTY Sanitization:** Split Artifact Broker transport into dedicated logical channels (Control, Artifact Transfer, Telemetry, PTY Shell) and mandated host-side ANSI/OSC escape-sequence filtering.
3. **CLI/FSM Interactive Lifecycle Alignment:** Clarified batch teardown (`S15`) vs. `--keep-alive` (`S12` idle lease) and fresh-CoW replay via `apate shell <id>`.
4. **In-VM Service Relay:** Defined inner-firmware listening socket discovery (`M5`) mapped onto `10.88.0.2` / `gvproxy` tunnel inside Execution VMs.
5. **Per-Component Opaque Blobs & Pure-Python RO Config Block:** Updated `VM1` to emit one CAS blob per extracted `FirmwareComponent` and attached all `NATIVE` closure blobs + deterministic RO config block to `VM2`.
6. **Provenance Ancestry & Researcher Overrides:** Separated `artifact_lineage` from `claim_derivation_parents[]` and added append-only `RESEARCHER_OVERRIDE` (`apate profile override`).
7. **Deterministic Recovery Tie-Breaking:** Fixed candidate priority (`milestone -> timestamp -> fidelity_impact -> tx_id`) and cold QCOW2 overlay resets for `S11`.
8. **Declarative Probe DSL & Adequacy Decision Matrix:** Locked exact verdict mapping (`INADEQUATE`, `INDETERMINATE`, `ADEQUATE_WITH_CAVEATS`, `ADEQUATE`) and YAML Probe DSL.
9. **Capsule Redaction Profiles & Phase 0A Verification:** Added `STRICT_PUBLIC` vs. `INTERNAL_LAB` redaction profiles, verified canonical repos/licenses for `FIRMENSTEIN` (Apache-2.0), `FIRMWELL` (GPL-3.0), `Pandawan` (MIT), `Unblob`/`Binwalk v3`/`Moria`/`Mithril` (MIT), `gvproxy` (Apache-2.0), `passt` (GPL-2.0+), `Hoedur` (AGPL-3.0), and `MultiFuzz` (MIT/Apache-2.0), and clarified docs-only Phase 0 scaffolding.
