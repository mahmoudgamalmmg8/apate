"""Bounded XDG workspace management, read-only preflight, and verifiable purge."""

from __future__ import annotations

import json
import os
import platform
import shutil
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import psutil
from platformdirs import user_cache_dir, user_config_dir, user_data_dir, user_runtime_dir


@dataclass(frozen=True)
class WorkspacePaths:
    root: Path
    config_dir: Path
    data_dir: Path
    cache_dir: Path
    runtime_dir: Path
    cas_dir: Path
    db_path: Path
    experiments_dir: Path
    workers_dir: Path
    manifest_path: Path

    def ensure_dirs(self) -> None:
        for d in (
            self.config_dir,
            self.data_dir,
            self.cache_dir,
            self.runtime_dir,
            self.cas_dir,
            self.experiments_dir,
            self.workers_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)
        if not self.manifest_path.exists():
            self.manifest_path.write_text(
                json.dumps(
                    {
                        "managed_by": "apate",
                        "directories": [
                            str(self.config_dir),
                            str(self.data_dir),
                            str(self.cache_dir),
                            str(self.runtime_dir),
                        ],
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )


def resolve_workspace(workspace_override: Path | str | None = None) -> WorkspacePaths:
    """Resolve strictly bounded XDG directories or an explicit --workspace directory."""
    if workspace_override is not None:
        base = Path(workspace_override).expanduser().resolve()
        config_dir = base / "config"
        data_dir = base / "data"
        cache_dir = base / "cache"
        runtime_dir = base / "runtime"
    else:
        config_dir = Path(user_config_dir("apate"))
        data_dir = Path(user_data_dir("apate"))
        cache_dir = Path(user_cache_dir("apate"))
        runtime_dir = Path(user_runtime_dir("apate"))
        base = data_dir

    return WorkspacePaths(
        root=base,
        config_dir=config_dir,
        data_dir=data_dir,
        cache_dir=cache_dir,
        runtime_dir=runtime_dir,
        cas_dir=data_dir / "cas",
        db_path=data_dir / "apate.sqlite3",
        experiments_dir=data_dir / "experiments",
        workers_dir=cache_dir / "workers",
        manifest_path=data_dir / "workspace_manifest.json",
    )


@dataclass
class PreflightCheck:
    name: str
    status: str  # OK | WARN | MISSING | INFO
    detail: str
    remediation: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def run_preflight(paths: WorkspacePaths) -> dict[str, Any]:
    """Strictly read-only host environment audit (zero host modifications)."""
    checks: list[PreflightCheck] = []

    os_name = platform.system()
    arch = platform.machine()
    kernel = platform.release()
    checks.append(
        PreflightCheck(
            name="host_platform",
            status="OK" if (os_name == "Linux" and arch == "x86_64") else "WARN",
            detail=f"{os_name} {arch} (kernel {kernel})",
            remediation=(
                None
                if (os_name == "Linux" and arch == "x86_64")
                else "Tier-1 reference host is x86_64 Linux + KVM"
            ),
        )
    )

    mem = psutil.virtual_memory()
    total_gb = mem.total / (1024**3)
    avail_gb = mem.available / (1024**3)
    checks.append(
        PreflightCheck(
            name="host_memory",
            status="OK" if total_gb >= 14.5 else "WARN",
            detail=f"{total_gb:.1f} GiB total ({avail_gb:.1f} GiB available)",
            remediation=None if total_gb >= 14.5 else "Minimum 16 GiB RAM recommended for KVM VMs",
        )
    )

    disk_target = paths.data_dir if paths.data_dir.exists() else Path.home()
    usage = shutil.disk_usage(disk_target)
    free_gb = usage.free / (1024**3)
    checks.append(
        PreflightCheck(
            name="host_disk",
            status="OK" if free_gb >= 20.0 else "WARN",
            detail=f"{free_gb:.1f} GiB free on {disk_target}",
            remediation=None if free_gb >= 20.0 else "At least 50 GiB free SSD space recommended",
        )
    )

    kvm_path = Path("/dev/kvm")
    kvm_rw = kvm_path.exists() and os.access(kvm_path, os.R_OK | os.W_OK)
    checks.append(
        PreflightCheck(
            name="kvm_acceleration",
            status="OK" if kvm_rw else "MISSING",
            detail="/dev/kvm RW" if kvm_rw else "/dev/kvm missing or not RW",
            remediation=(
                None
                if kvm_rw
                else "Add user to kvm group manually: sudo usermod -aG kvm $USER && newgrp kvm"
            ),
        )
    )

    vsock_path = Path("/dev/vhost-vsock")
    vsock_rw = vsock_path.exists() and os.access(vsock_path, os.R_OK | os.W_OK)
    checks.append(
        PreflightCheck(
            name="broker_transport",
            status="OK",
            detail=(
                "/dev/vhost-vsock RW (vhost-vsock + virtio-serial available)"
                if vsock_rw
                else "/dev/vhost-vsock not user-RW -> using unprivileged virtio-serial Unix socket default"
            ),
            remediation=None,
        )
    )

    qemu_x86 = shutil.which("qemu-system-x86_64")
    checks.append(
        PreflightCheck(
            name="qemu_system_x86_64",
            status="OK" if qemu_x86 else "MISSING",
            detail=qemu_x86 or "not found in PATH",
            remediation=(
                None
                if qemu_x86
                else "Install manually (Debian/Ubuntu): sudo apt install qemu-system-x86 qemu-utils"
            ),
        )
    )

    qemu_img = shutil.which("qemu-img")
    checks.append(
        PreflightCheck(
            name="qemu_img",
            status="OK" if qemu_img else "MISSING",
            detail=qemu_img or "not found in PATH",
            remediation=None if qemu_img else "Install manually: sudo apt install qemu-utils",
        )
    )

    gvproxy = shutil.which("gvproxy")
    passt = shutil.which("passt")
    net_detail = (
        f"gvproxy={gvproxy or 'absent'}, passt={passt or 'absent'} "
        "(built-in isolated Python NetworkBroker active)"
    )
    checks.append(
        PreflightCheck(
            name="network_broker_stack",
            status="OK" if (gvproxy or passt) else "INFO",
            detail=net_detail,
            remediation=None,
        )
    )

    readelf = shutil.which("readelf")
    binwalk = shutil.which("binwalk")
    unblob = shutil.which("unblob")
    mithril = shutil.which("mithril")
    checks.append(
        PreflightCheck(
            name="auxiliary_tools",
            status="INFO",
            detail=(
                f"readelf={'yes' if readelf else 'no'}, "
                f"binwalk={'yes' if binwalk else 'no'}, "
                f"unblob={'yes' if unblob else 'no'}, "
                f"mithril={'yes' if mithril else 'no'}"
            ),
            remediation=None,
        )
    )

    tier_s1_ready = bool(kvm_rw and qemu_x86)
    return {
        "tier_s1_kvm_ready": tier_s1_ready,
        "broker_transport_default": "vhost-vsock" if vsock_rw else "virtio-serial",
        "workspace_root": str(paths.root),
        "checks": [c.to_dict() for c in checks],
    }


def purge_workspace(paths: WorkspacePaths, dry_run: bool = False) -> list[str]:
    """Cleanly remove manifest-tracked APATE workspace directories."""
    removed: list[str] = []
    targets = list(
        dict.fromkeys([paths.runtime_dir, paths.cache_dir, paths.config_dir, paths.data_dir])
    )
    for target in targets:
        if target.exists():
            removed.append(str(target))
            if not dry_run:
                # Ensure read-only CAS files (0444) can be cleanly unlinked during purge
                for root_str, _dirs, files in os.walk(target):
                    for fname in files:
                        fpath = Path(root_str) / fname
                        try:
                            os.chmod(fpath, 0o600)
                        except OSError:
                            pass
                shutil.rmtree(target)
    return removed
