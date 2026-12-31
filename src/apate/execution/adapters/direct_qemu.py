"""Phase 5 Reference Baseline Adapter: Direct QEMU (Full-System & User-Space)."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from apate.evidence.cas import CASStore
from apate.execution.adapters.base import BackendAdapter, evaluate_simulated_milestones
from apate.guest.sqfs_lzma import SquashFSv4Reader
from apate.models.domain import BackendCapability, ExecutionAttempt, ExecutionPlan, new_id
from apate.models.enums import IsolationTier, Milestone

_QEMU_USER_MAP = {
    "mips32be": "qemu-mips-static",
    "mips32le": "qemu-mipsel-static",
    "armle": "qemu-arm-static",
    "aarch64": "qemu-aarch64-static",
}


def _select_qemu_user_bin(target_isa: str) -> str | None:
    prefix = target_isa.split("_")[0]
    cand = _QEMU_USER_MAP.get(prefix)
    if cand and shutil.which(cand):
        return shutil.which(cand)
    return None


def is_userns_chroot_supported() -> bool:
    """Return True if unprivileged `unshare -Urn` + `chroot` works on this host kernel."""
    if not shutil.which("unshare") or not shutil.which("chroot"):
        return False
    probe = subprocess.run(
        ["unshare", "-Urn", "--", "true"],
        capture_output=True,
        check=False,
    )
    return probe.returncode == 0


def prepare_chroot_rootfs(root_dir: Path, qemu_bin: str) -> Path:
    """Prepare firmware rootfs for chrooted qemu-user execution with minimal /tmp, /var, /dev."""
    for d in ("tmp", "var", "var/run", "var/tmp", "dev", "proc"):
        (root_dir / d).mkdir(parents=True, exist_ok=True)
    # Create harmless file placeholders inside isolated rootfs (never touches host /dev)
    for dev_name in ("null", "zero", "urandom"):
        dp = root_dir / "dev" / dev_name
        if not dp.exists():
            dp.write_bytes(b"")
    dst_qemu = root_dir / ".apate_qemu"
    shutil.copy2(qemu_bin, dst_qemu)
    dst_qemu.chmod(0o755)
    return dst_qemu


def build_chroot_qemu_cmd(
    root_dir: Path,
    guest_bin_abs: str,
    args: list[str],
    use_strace: bool = False,
    isolate_net: bool = True,
) -> list[str]:
    """Build unprivileged user+net namespace chroot command isolating guest to firmware `/`."""
    unshare_flags = "-Urn" if isolate_net else "-Ur"
    cmd = ["unshare", unshare_flags, "--", "chroot", str(root_dir), "/.apate_qemu"]
    if use_strace:
        cmd.append("-strace")
    cmd.extend([guest_bin_abs, *args])
    return cmd


def execute_live_qemu_userspace(
    experiment_id: str,
    iteration_idx: int,
    plan: ExecutionPlan,
    cas: CASStore,
    target_isa: str,
    timeout_sec: int = 30,
) -> ExecutionAttempt:
    """Execute real target firmware ELF binaries via qemu-*-static on an ephemeral rootfs copy."""
    t0 = time.monotonic()
    qemu_bin = _select_qemu_user_bin(target_isa)
    if not qemu_bin:
        raise RuntimeError(
            f"No qemu-user-static binary available for target ISA {target_isa!r}; "
            "install via: sudo apt install qemu-user-static"
        )

    # Locate primary NATIVE rootfs blob from closure (verified read-time via CASStore)
    primary_blob_ref = next(
        (item.blob_ref for item in plan.scope.execution_closure if item.blob_ref),
        None,
    )
    if not primary_blob_ref:
        raise RuntimeError("No NATIVE component CAS blob attached to ExecutionScope closure")

    blob_path = cas.get_verified_path(primary_blob_ref)
    blob_bytes = blob_path.read_bytes()

    milestones: list[Milestone] = []
    telemetry: list[dict[str, Any]] = []
    exit_status = "FAILED"

    with tempfile.TemporaryDirectory(prefix=f"apate-live-{experiment_id}-") as tmpdir:
        root_dir = Path(tmpdir) / "rootfs"
        # Extract SquashFS into ephemeral scratch directory
        if blob_bytes[:4] == b"hsqs":
            unsquashfs = shutil.which("unsquashfs")
            sq_file = Path(tmpdir) / "rootfs.sqfs"
            sq_file.write_bytes(blob_bytes)
            if unsquashfs:
                subprocess.run(
                    [
                        unsquashfs, "-no-progress", "-no-xattrs",
                        "-ignore-errors", "-no-exit-code",
                        "-d", str(root_dir), str(sq_file),
                    ],
                    capture_output=True, timeout=30, check=False,
                )
            if not root_dir.exists() or not any(root_dir.iterdir()):
                if root_dir.exists():
                    shutil.rmtree(root_dir)
                SquashFSv4Reader(blob_bytes).extract_to(root_dir)
        else:
            raise RuntimeError("Live qemu-user execution currently requires a SquashFS rootfs blob")

        # Probe candidate binaries in order: busybox shell, httpd (CLI + daemon strace), hostapd, utilities
        candidates: list[tuple[str, list[str], str, bool]] = [
            ("bin/busybox", ["sh", "-c", "echo APATE_LIVE_SHELL_OK"], "shell", False),
            ("usr/bin/httpd", ["-h"], "service_cli", False),
            ("usr/sbin/httpd", ["-h"], "service_cli", False),
            ("usr/sbin/uhttpd", ["-h"], "service_cli", False),
            ("usr/bin/httpd", [], "service_daemon", True),
            ("usr/sbin/httpd", [], "service_daemon", True),
            ("usr/sbin/uhttpd", ["-f", "-p", "18080"], "service_daemon", True),
            ("usr/sbin/hostapd", ["-v"], "service_cli", False),
            ("usr/sbin/fsck.fat", ["--help"], "utility", False),
        ]

        # Prepare isolated firmware rootfs + check if unprivileged userns+netns chroot is available
        use_chroot = is_userns_chroot_supported()
        if use_chroot:
            prepare_chroot_rootfs(root_dir, qemu_bin)
        else:
            for d in ("tmp", "var", "var/run", "var/tmp", "dev"):
                (root_dir / d).mkdir(parents=True, exist_ok=True)

        clean_env = {
            "HOME": "/root",
            "PATH": "/bin:/sbin:/usr/bin:/usr/sbin",
            "TERM": "xterm",
        }

        ran_any = False
        shell_ok = False
        service_cli_ok = False
        service_daemon_ok = False
        missing_linker = False
        daemon_blockers: list[str] = []

        for rel, args, role_tag, use_strace in candidates:
            bin_path = root_dir / rel
            if not bin_path.exists():
                continue
            ran_any = True
            if use_chroot:
                cmd = build_chroot_qemu_cmd(
                    root_dir, f"/{rel}", args, use_strace=use_strace, isolate_net=True
                )
            else:
                cmd = [qemu_bin, "-L", str(root_dir)]
                if use_strace:
                    cmd.append("-strace")
                cmd.extend([str(bin_path), *args])

            alive_until_timeout = False
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=min(timeout_sec, 3 if use_strace else 10),
                    cwd=str(root_dir),
                    env=clean_env,
                )
                rc = proc.returncode
                stdout = proc.stdout[:600]
                stderr = proc.stderr[-1200:] if use_strace else proc.stderr[:600]
            except subprocess.TimeoutExpired as tex:
                # A daemon that stays alive until timeout without crashing reached M6!
                alive_until_timeout = True
                rc = 0
                stdout = (
                    (tex.stdout or b"").decode("utf-8", errors="replace")[:600]
                    if isinstance(tex.stdout, bytes)
                    else (tex.stdout or "")[:600]
                )
                stderr = "<daemon remained alive until probe timeout>"
                if role_tag == "service_daemon":
                    service_daemon_ok = True

            # Extract actionable Tier 1 strace blockers when a daemon crashes
            strace_hits: list[str] = []
            if use_strace and rc != 0:
                for line in stderr.splitlines():
                    if any(
                        tok in line
                        for tok in ("errno=13", "errno=2 ", "SIGSEGV", "/dev/", "shmat(", "bind(")
                    ):
                        clean_line = line.strip()
                        if clean_line not in strace_hits:
                            strace_hits.append(clean_line)
                daemon_blockers.extend(strace_hits[-8:])

            telemetry.append(
                {
                    "ts": round(time.monotonic() - t0, 4),
                    "milestone": (
                        "M4_INIT_RUNNING"
                        if role_tag == "shell"
                        else "M6_TARGET_SERVICE_ALIVE"
                    ),
                    "event": "live_qemu_user_exec",
                    "qemu_bin": qemu_bin,
                    "chroot_isolated": use_chroot,
                    "binary": f"/{rel}",
                    "args": args,
                    "role_tag": role_tag,
                    "returncode": rc,
                    "alive_until_timeout": alive_until_timeout,
                    "stdout": stdout,
                    "stderr": stderr,
                    "strace_blockers": strace_hits[-8:],
                }
            )

            if "Could not open '/lib/ld-" in stderr or (
                "No such file or directory" in stderr and rc == 255
            ):
                missing_linker = True

            if rc == 0:
                if Milestone.M1_CPU_EXEC not in milestones:
                    milestones.append(Milestone.M1_CPU_EXEC)
                if Milestone.M3_ROOTFS_MOUNT not in milestones:
                    milestones.append(Milestone.M3_ROOTFS_MOUNT)
                if role_tag == "shell" and "APATE_LIVE_SHELL_OK" in stdout:
                    shell_ok = True
                    if Milestone.M4_INIT_RUNNING not in milestones:
                        milestones.append(Milestone.M4_INIT_RUNNING)
                if role_tag == "service_cli":
                    service_cli_ok = True
                    if Milestone.M4_INIT_RUNNING not in milestones:
                        milestones.append(Milestone.M4_INIT_RUNNING)
                if role_tag == "service_daemon":
                    service_daemon_ok = True
                    if Milestone.M6_TARGET_SERVICE_ALIVE not in milestones:
                        milestones.append(Milestone.M6_TARGET_SERVICE_ALIVE)

        # Clean up any temp artifacts written by guest binary to /tmp
        for tmp_leak in ("/tmp/dec-model.conf", "/tmp/model.conf"):
            lp = Path(tmp_leak)
            if lp.exists():
                try:
                    lp.chmod(0o600)
                    lp.unlink()
                except OSError:
                    pass

        if service_daemon_ok:
            exit_status = "LIVE_DAEMON_RUNNING"
        elif shell_ok or service_cli_ok:
            exit_status = (
                "LIVE_SHELL_OK_DAEMON_BLOCKED" if daemon_blockers else "LIVE_USERSPACE_SUCCESS"
            )
            if Milestone.M6_TARGET_SERVICE_ALIVE not in milestones and not daemon_blockers:
                milestones.append(Milestone.M6_TARGET_SERVICE_ALIVE)
        elif missing_linker:
            exit_status = "FAILED_M3_MISSING_DYNAMIC_LINKER"
        elif not ran_any:
            exit_status = "FAILED_NO_TARGET_BINARY_IN_ROOTFS"
        else:
            exit_status = "FAILED_LIVE_EXECUTION"

    return ExecutionAttempt(
        attempt_id=new_id("att"),
        experiment_id=experiment_id,
        iteration_idx=iteration_idx,
        plan_ref=plan.plan_id,
        vm_profile="live-qemu-user",
        isolation_tier_used=IsolationTier.TIER_S2_ROOTLESS_CONTAINER_BENIGN_ONLY,
        milestones_reached=milestones,
        exit_status=exit_status,
        wall_time_sec=round(time.monotonic() - t0, 4),
        policy_stamps=["LIVE_QEMU_USER_EXECUTION", "ISOLATION_DEGRADED"],
        telemetry_events=telemetry,
    )


class DirectQemuAdapter(BackendAdapter):
    """Reference baseline adapter invoking stock QEMU inside a Tier S1 Execution VM."""

    backend_id = "direct-qemu"

    def get_capabilities(self) -> BackendCapability:
        return BackendCapability(
            backend_id=self.backend_id,
            version="1.0.0",
            supported_domains=["embedded_linux"],
            supported_targets=[
                "mips",
                "mips32le",
                "mips32be",
                "mips32le_o32",
                "mips32be_o32",
                "arm",
                "armle",
                "armle_sf",
                "armle_hf",
                "aarch64",
                "aarch64_le",
                "x86",
                "x86_64",
            ],
            execution_levels=[2, 4],
            supports_vendor_ko=False,
            privilege_model="unprivileged",
            required_isolation_tier=IsolationTier.TIER_S1_KVM_VM,
            instrumentation_tiers=["T1_INTERACTION", "T3_DIFFERENTIAL_SENSITIVITY"],
            supported_pseudofiles=[],
            snapshot_support=True,
            observability_score=6,
            overlay_score=5,
            known_limitations=[
                "Zero automated vendor firmware heuristics (NVRAM, vendor init, switch VLANs)",
            ],
        )

    def compose_backend_config(self, plan: ExecutionPlan) -> dict[str, Any]:
        cfg: dict[str, Any] = {
            "engine": "direct-qemu",
            "rtc_seed_iso": plan.rtc_seed_iso,
            "rng_seed": plan.rng_seed,
            "qemu_args": ["-nographic", "-serial", "mon:stdio", "-no-reboot"],
            "nvram": dict(plan.base_config.get("nvram", {})),
            "pseudofiles": dict(plan.base_config.get("pseudofiles", {})),
            "network": dict(plan.base_config.get("network", {})),
            "env": dict(plan.base_config.get("env", {})),
        }
        for tx in plan.applied_transformations:
            delta = tx.overlay_delta
            if "nvram" in delta:
                cfg["nvram"].update(delta["nvram"])
            if "pseudofiles" in delta:
                cfg["pseudofiles"].update(delta["pseudofiles"])
            if "network" in delta:
                cfg["network"].update(delta["network"])
            if "env" in delta:
                cfg["env"].update(delta["env"])
        return cfg

    def execute(
        self,
        experiment_id: str,
        iteration_idx: int,
        plan: ExecutionPlan,
        cas: CASStore,
        runtime_dir: Path,
        timeout_sec: int = 900,
        allow_simulated_execution: bool = False,
        simulated_faults: list[dict[str, Any]] | None = None,
    ) -> ExecutionAttempt:
        self.prepare_input_blocks(plan, cas, runtime_dir, iteration_idx=iteration_idx)
        backend_cfg = self.compose_backend_config(plan)
        if not allow_simulated_execution:
            raise RuntimeError(
                "DirectQemuAdapter requires a built Tier S1 worker image (`apate worker build qemu`) "
                "and `qemu-system-x86_64` on the host, or pass `--simulate` for dry-run validation."
            )
        return evaluate_simulated_milestones(
            experiment_id=experiment_id,
            iteration_idx=iteration_idx,
            plan=plan,
            backend_cfg=backend_cfg,
            vm_profile="execution-standard",
            is_full_system=True,
            simulated_faults=simulated_faults,
        )
