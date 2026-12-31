"""Disposable Worker VM Provider (Tier S1 QEMU/KVM), RO Config Block, Tier S2, & Watchdog Reaper.

Security invariants:
- Minimal hardened QEMU/KVM: -enable-kvm -nodefaults -nographic -display none -sandbox on.
- Zero USB, VGA, audio, clipboard, 9p, or virtio-fs devices.
- Unprivileged virtio-serial-pci Unix sockets by default; vhost-vsock-pci only when user-RW.
- Ephemeral QCOW2 CoW scratch disk destroyed on teardown.
- Pure-Python length-prefixed JSON RO config block (zero host mkfs/mount).
"""

from __future__ import annotations

import abc
import hashlib
import json
import os
import shutil
import signal
import struct
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import psutil

from apate.brokers.network_broker import NetworkBroker
from apate.control.policy import PolicyEngine, PolicyViolationError, WorkerQuota
from apate.models.enums import InputRisk, IsolationTier

RO_CONFIG_MAGIC = b"APCF"
RO_CONFIG_HEADER = struct.Struct(">4sI32s")

FORBIDDEN_QEMU_DEVICES = (
    "virtio-9p",
    "9pfs",
    "vhost-user-fs",
    "virtio-fs",
    "usb-ehci",
    "usb-xhci",
    "qemu-xhci",
    "usb-tablet",
    "VGA",
    "qxl",
    "virtio-gpu",
    "intel-hda",
    "ac97",
    "sb16",
    "spice",
    "vnc",
)


def encode_ro_config_block(config: dict[str, Any], out_path: Path) -> Path:
    """Write a deterministic length-prefixed JSON + SHA-256 RO raw block (zero host mount)."""
    raw_json = json.dumps(config, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(raw_json).digest()
    header = RO_CONFIG_HEADER.pack(RO_CONFIG_MAGIC, len(raw_json), digest)
    payload = header + raw_json
    # Pad to 512-byte sector boundary for virtio-blk compatibility
    remainder = len(payload) % 512
    if remainder:
        payload += b"\x00" * (512 - remainder)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(payload)
    os.chmod(out_path, 0o444)
    return out_path


def decode_ro_config_block(block_path: Path) -> dict[str, Any]:
    """Decode and verify SHA-256 of a raw RO config block inside the guest worker."""
    data = block_path.read_bytes()
    if len(data) < RO_CONFIG_HEADER.size:
        raise ValueError("RO config block smaller than header")
    magic, length, expected_sha = RO_CONFIG_HEADER.unpack(data[: RO_CONFIG_HEADER.size])
    if magic != RO_CONFIG_MAGIC:
        raise ValueError(f"Invalid RO config block magic: {magic!r}")
    raw_json = data[RO_CONFIG_HEADER.size : RO_CONFIG_HEADER.size + length]
    if len(raw_json) != length:
        raise ValueError("Truncated RO config block payload")
    if hashlib.sha256(raw_json).digest() != expected_sha:
        raise ValueError("RO config block SHA-256 mismatch")
    parsed = json.loads(raw_json.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("RO config block payload must be JSON object")
    return parsed


@dataclass
class VMConfig:
    vm_id: str
    worker_image: Path
    quota: WorkerQuota
    ro_input_blocks: list[Path] = field(default_factory=list)
    ro_config_block: Path | None = None
    enable_network: bool = False
    use_vsock: bool = False
    vsock_cid: int | None = None
    rtc_base_iso: str = "2024-01-01T00:00:00"
    kernel_path: Path | None = None
    initrd_path: Path | None = None


@dataclass
class VMHandle:
    vm_id: str
    pid: int | None
    runtime_dir: Path
    scratch_qcow2: Path
    qmp_socket: Path
    broker_socket: Path
    telemetry_socket: Path
    shell_socket: Path
    net_socket: Path | None
    cmdline: list[str]
    isolation_tier: IsolationTier = IsolationTier.TIER_S1_KVM_VM
    process: subprocess.Popen[bytes] | None = None


class WatchdogReaper:
    """Tracks active worker PIDs/overlays in runtime_dir and reclaims orphans after crashes."""

    def __init__(self, runtime_dir: Path) -> None:
        self._runtime_dir = runtime_dir
        self._runtime_dir.mkdir(parents=True, exist_ok=True)
        self._registry_path = self._runtime_dir / "active_workers.json"

    def _load(self) -> dict[str, dict[str, Any]]:
        if not self._registry_path.exists():
            return {}
        try:
            return json.loads(self._registry_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}

    def _save(self, data: dict[str, dict[str, Any]]) -> None:
        tmp = self._registry_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        tmp.replace(self._registry_path)

    def register(self, vm_id: str, pid: int | None, cleanup_paths: list[Path]) -> None:
        reg = self._load()
        reg[vm_id] = {
            "pid": pid,
            "cleanup_paths": [str(p) for p in cleanup_paths],
        }
        self._save(reg)

    def unregister(self, vm_id: str) -> None:
        reg = self._load()
        if vm_id in reg:
            del reg[vm_id]
            self._save(reg)

    def reap_orphans(self) -> dict[str, Any]:
        """Kill any lingering APATE worker processes and remove leftover overlays/sockets."""
        reg = self._load()
        killed_pids: list[int] = []
        removed_paths: list[str] = []

        for _vm_id, entry in list(reg.items()):
            pid = entry.get("pid")
            if isinstance(pid, int) and pid > 1 and psutil.pid_exists(pid):
                try:
                    proc = psutil.Process(pid)
                    proc.terminate()
                    try:
                        proc.wait(timeout=3)
                    except psutil.TimeoutExpired:
                        proc.kill()
                    killed_pids.append(pid)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
            for raw_path in entry.get("cleanup_paths", []):
                p = Path(raw_path)
                if p.exists():
                    try:
                        if p.is_dir():
                            shutil.rmtree(p)
                        else:
                            os.chmod(p, 0o600)
                            p.unlink()
                        removed_paths.append(str(p))
                    except OSError:
                        pass

        self._save({})
        return {"killed_pids": killed_pids, "removed_paths": removed_paths}


class VMProvider(abc.ABC):
    """Abstract VMProvider allowing future Cloud Hypervisor or vfkit backends."""

    @abc.abstractmethod
    def build_command(self, config: VMConfig, runtime_dir: Path) -> tuple[list[str], VMHandle]:
        """Construct hardened launch command and handle metadata without executing."""

    @abc.abstractmethod
    def launch(self, config: VMConfig) -> VMHandle:
        """Provision ephemeral CoW disk and start the disposable VM."""

    @abc.abstractmethod
    def teardown(self, handle: VMHandle) -> dict[str, Any]:
        """Terminate VM process group and destroy ephemeral scratch artifacts."""


def audit_qemu_cmdline(cmdline: list[str]) -> dict[str, Any]:
    """Static security audit verifying minimal QEMU device surface and zero forbidden flags."""
    joined = " ".join(cmdline)
    violations: list[str] = []

    if "-nodefaults" not in cmdline:
        violations.append("missing -nodefaults")
    if "-sandbox" not in cmdline or "on" not in joined:
        violations.append("missing -sandbox on")
    if "-nographic" not in cmdline or "-display" not in cmdline:
        violations.append("missing headless -nographic / -display none")
    if "-netdev user" in joined:
        violations.append("forbidden stock QEMU SLIRP (-netdev user) detected")

    for forbidden in FORBIDDEN_QEMU_DEVICES:
        if forbidden.lower() in joined.lower():
            violations.append(f"forbidden device/feature present: {forbidden}")

    return {"ok": len(violations) == 0, "violations": violations}


def audit_live_qmp_pci(qmp_socket: Path, timeout_sec: float = 5.0) -> dict[str, Any]:
    """Query a live running QEMU/KVM instance via QMP to verify KVM and minimal PCI surface."""
    import socket as _socket

    s = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
    s.settimeout(timeout_sec)
    s.connect(str(qmp_socket))
    try:
        fh = s.makefile("rwb", buffering=0)
        greeting = json.loads(fh.readline())
        fh.write(b'{"execute":"qmp_capabilities"}\n')
        fh.readline()
        fh.write(b'{"execute":"query-kvm"}\n')
        kvm_resp = json.loads(fh.readline()).get("return", {})
        fh.write(b'{"execute":"query-pci"}\n')
        pci_resp = json.loads(fh.readline()).get("return", [])

        devices: list[str] = []
        violations: list[str] = []
        for bus in pci_resp:
            for dev in bus.get("devices", []):
                desc = str(dev.get("qdev_id") or dev.get("class_info", {}).get("desc") or "")
                devices.append(desc)
                for bad in ("usb", "vga", "display", "audio", "9p", "virtio-fs"):
                    if bad in desc.lower():
                        violations.append(f"forbidden live PCI device: {desc}")
        return {
            "ok": bool(kvm_resp.get("enabled")) and len(violations) == 0,
            "qemu_version": greeting.get("QMP", {}).get("version", {}).get("qemu", {}),
            "kvm": kvm_resp,
            "pci_devices": devices,
            "violations": violations,
        }
    finally:
        s.close()


class QemuKvmVMProvider(VMProvider):
    """Minimal hardened QEMU/KVM disposable worker VM provider (Tier S1)."""

    def __init__(
        self,
        runtime_root: Path,
        network_broker: NetworkBroker | None = None,
        qemu_bin: str | None = None,
        qemu_img_bin: str | None = None,
    ) -> None:
        self._runtime_root = runtime_root
        self._runtime_root.mkdir(parents=True, exist_ok=True)
        self._network_broker = network_broker or NetworkBroker()
        self._qemu_bin = qemu_bin or shutil.which("qemu-system-x86_64") or "qemu-system-x86_64"
        self._qemu_img_bin = qemu_img_bin or shutil.which("qemu-img") or "qemu-img"
        self._reaper = WatchdogReaper(runtime_root)

    def build_command(self, config: VMConfig, runtime_dir: Path) -> tuple[list[str], VMHandle]:
        scratch_qcow2 = runtime_dir / f"{config.vm_id}-scratch.qcow2"
        qmp_socket = runtime_dir / f"{config.vm_id}-qmp.sock"
        broker_socket = runtime_dir / f"{config.vm_id}-broker.sock"
        telemetry_socket = runtime_dir / f"{config.vm_id}-telemetry.sock"
        shell_socket = runtime_dir / f"{config.vm_id}-shell.sock"
        net_socket = runtime_dir / f"{config.vm_id}-net.sock" if config.enable_network else None

        cmd: list[str] = [
            self._qemu_bin,
            "-name",
            f"apate-{config.vm_id}",
            "-machine",
            "q35,accel=kvm",
            "-cpu",
            "host",
            "-smp",
            str(config.quota.vcpus),
            "-m",
            f"{config.quota.ram_mb}M",
            "-nodefaults",
            "-nographic",
            "-display",
            "none",
            "-sandbox",
            "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
            "-rtc",
            f"base={config.rtc_base_iso},clock=vm",
            "-device",
            "virtio-rng-pci",
            "-qmp",
            f"unix:{qmp_socket},server=on,wait=off",
            # Ephemeral writable CoW overlay as /dev/vda
            "-drive",
            f"file={scratch_qcow2},format=qcow2,if=virtio,cache=writeback",
        ]

        if config.kernel_path:
            cmd.extend(["-kernel", str(config.kernel_path)])
        if config.initrd_path:
            cmd.extend(["-initrd", str(config.initrd_path)])

        # Attach immutable CAS blobs strictly read-only (/dev/vdb ..)
        for idx, ro_blob in enumerate(config.ro_input_blocks):
            cmd.extend(
                [
                    "-drive",
                    f"file={ro_blob},format=raw,if=virtio,readonly=on,id=ro_in_{idx}",
                ]
            )
        if config.ro_config_block:
            cmd.extend(
                [
                    "-drive",
                    f"file={config.ro_config_block},format=raw,if=virtio,readonly=on,id=ro_cfg",
                ]
            )

        # Dedicated multiplexed channels over unprivileged virtio-serial-pci
        cmd.extend(["-device", "virtio-serial-pci,id=apate_vserial"])
        for chan_name, sock in (
            ("apate.broker", broker_socket),
            ("apate.telemetry", telemetry_socket),
            ("apate.shell", shell_socket),
        ):
            cid = chan_name.replace(".", "_")
            cmd.extend(
                [
                    "-chardev",
                    f"socket,id={cid},path={sock},server=off",
                    "-device",
                    f"virtserialport,bus=apate_vserial.0,chardev={cid},name={chan_name}",
                ]
            )

        # Optional vhost-vsock only when /dev/vhost-vsock is user-RW and requested
        if config.use_vsock and config.vsock_cid is not None:
            cmd.extend(["-device", f"vhost-vsock-pci,guest-cid={config.vsock_cid}"])

        # Isolated user-space network or zero NICs
        if config.enable_network and net_socket is not None:
            cmd.extend(self._network_broker.build_qemu_netdev_args(net_socket, disable_nic=False))
        else:
            cmd.extend(self._network_broker.build_qemu_netdev_args(runtime_dir / "none", True))

        audit = audit_qemu_cmdline(cmd)
        if not audit["ok"]:
            raise PolicyViolationError(f"QEMU command failed security audit: {audit['violations']}")

        handle = VMHandle(
            vm_id=config.vm_id,
            pid=None,
            runtime_dir=runtime_dir,
            scratch_qcow2=scratch_qcow2,
            qmp_socket=qmp_socket,
            broker_socket=broker_socket,
            telemetry_socket=telemetry_socket,
            shell_socket=shell_socket,
            net_socket=net_socket,
            cmdline=cmd,
        )
        return cmd, handle

    def create_cow_overlay(self, backing_image: Path, overlay_path: Path, size_gb: int) -> Path:
        """Create an ephemeral QCOW2 copy-on-write overlay atop an immutable base image."""
        if not shutil.which(self._qemu_img_bin) and not Path(self._qemu_img_bin).exists():
            raise FileNotFoundError(
                f"qemu-img binary not found ({self._qemu_img_bin}); "
                "install via: sudo apt install qemu-utils"
            )
        overlay_path.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [
                self._qemu_img_bin,
                "create",
                "-f",
                "qcow2",
                "-F",
                "qcow2",
                "-b",
                str(backing_image),
                str(overlay_path),
                f"{size_gb}G",
            ],
            check=True,
            capture_output=True,
        )
        return overlay_path

    def launch(self, config: VMConfig) -> VMHandle:
        if not shutil.which(self._qemu_bin) and not Path(self._qemu_bin).exists():
            raise FileNotFoundError(
                f"qemu-system-x86_64 not found ({self._qemu_bin}). "
                "Install manually: sudo apt install qemu-system-x86 qemu-utils"
            )
        vm_runtime = self._runtime_root / config.vm_id
        vm_runtime.mkdir(parents=True, exist_ok=True)
        cmd, handle = self.build_command(config, vm_runtime)
        self.create_cow_overlay(
            config.worker_image, handle.scratch_qcow2, config.quota.scratch_disk_gb
        )

        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        handle.pid = proc.pid
        handle.process = proc
        self._reaper.register(config.vm_id, proc.pid, [vm_runtime])
        return handle

    def teardown(self, handle: VMHandle) -> dict[str, Any]:
        terminated = False
        if handle.pid is not None and psutil.pid_exists(handle.pid):
            try:
                os.killpg(os.getpgid(handle.pid), signal.SIGTERM)
            except OSError:
                pass
            try:
                proc = psutil.Process(handle.pid)
                proc.wait(timeout=3)
            except (psutil.NoSuchProcess, psutil.TimeoutExpired):
                try:
                    os.killpg(os.getpgid(handle.pid), signal.SIGKILL)
                except OSError:
                    pass
            terminated = True

        if handle.runtime_dir.exists():
            shutil.rmtree(handle.runtime_dir, ignore_errors=True)
        self._reaper.unregister(handle.vm_id)
        return {
            "vm_id": handle.vm_id,
            "terminated": terminated,
            "runtime_cleaned": not handle.runtime_dir.exists(),
        }


class RootlessContainerProvider:
    """Tier S2 hardened rootless container runner — strictly KNOWN_BENIGN inputs only."""

    def __init__(self, policy: PolicyEngine, engine_bin: str | None = None) -> None:
        self._policy = policy
        self._engine = engine_bin or shutil.which("podman") or shutil.which("docker") or "podman"

    def build_command(
        self,
        image: str,
        command: list[str],
        input_risk: InputRisk,
        operation: str = "static_extraction",
        memory_mb: int = 2048,
        pids_limit: int = 128,
    ) -> list[str]:
        """Build hardened rootless container command; hard-blocked for UNTRUSTED inputs."""
        decision = self._policy.authorize_operation(
            operation=operation,
            input_risk=input_risk,
            requested_tier=IsolationTier.TIER_S2_ROOTLESS_CONTAINER_BENIGN_ONLY,
        )
        if decision.tier != IsolationTier.TIER_S2_ROOTLESS_CONTAINER_BENIGN_ONLY:
            raise PolicyViolationError("Tier S2 container not authorized by PolicyEngine")

        return [
            self._engine,
            "run",
            "--rm",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            f"--memory={memory_mb}m",
            f"--pids-limit={pids_limit}",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=512m",
            image,
            *command,
        ]
