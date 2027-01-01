"""Level 4 Full-System QEMU Boot Engine (MIPS32BE/LE Malta + ARM32 virt).

Rehosts unpacked embedded Linux firmware root filesystems (SquashFS or tar.gz) atop
substituted generic Linux 4.1 kernels (zero host sudo, zero host mount: packs rootfs via
unprivileged `mke2fs -d` into an ephemeral ext2 image).

Supports:
- MIPS32BE (`qemu-system-mips -M malta` + `vmlinux.mipseb.4`)
- MIPS32LE (`qemu-system-mipsel -M malta` + `vmlinux.mipsel.4`)
- ARM32 (`qemu-system-arm -M virt` + `zImage.armel`)

Epistemic honesty:
- Kernel substitution is recorded as SUBSTITUTED_KERNEL_4_1.
- Plugged static BusyBox (when firmware lacks /bin/busybox) is recorded as SYNTHESIZED_BUSYBOX_SHELL.
"""

from __future__ import annotations

import io
import os
import select
import shutil
import subprocess
import tarfile
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from apate.analysis.dynamic_cve import (
    install_runtime_inventory_collector,
    parse_runtime_inventory_from_console,
)
from apate.evidence.cas import CASStore
from apate.execution.analyst_bridge import (
    LocalPortBridge,
    QmpSnapshotManager,
    build_gdb_attach_bundle,
    check_local_proxy_reachable,
    parse_expose_spec,
    resolve_proxy_url,
)
from apate.execution.nvram_sentinel import (
    install_nvram_stubs_and_radar,
    install_runtime_sentinel,
    parse_radar_and_sentinel_from_console,
)
from apate.guest.fs_unpackers import (
    UBIFS_NODE_MAGIC,
    extract_cpio_newc_to_dir,
    extract_jffs2_to_dir,
    extract_ubifs_to_dir,
    find_jffs2_start,
)
from apate.guest.sqfs_lzma import SquashFSv4Reader
from apate.models.domain import ExecutionAttempt, ExecutionPlan, new_id
from apate.models.enums import IsolationTier, Milestone

DEFAULT_KERNELS_DIR = Path(__file__).resolve().parents[3] / "workers" / "kernels"

_ARCH_ASSET_MAP: dict[str, dict[str, str]] = {
    "mips32be": {
        "arch": "mips32be",
        "qemu": "qemu-system-mips",
        "machine": "malta",
        "cpu": "",
        "kernel": "vmlinux.mipseb.4",
        "busybox": "busybox.mipseb",
        "root_dev": "/dev/sda",
        "console": "ttyS0",
    },
    "mips32le": {
        "arch": "mips32le",
        "qemu": "qemu-system-mipsel",
        "machine": "malta",
        "cpu": "",
        "kernel": "vmlinux.mipsel.4",
        "busybox": "busybox.mipsel",
        "root_dev": "/dev/sda",
        "console": "ttyS0",
    },
    "armle": {
        "arch": "armle",
        "qemu": "qemu-system-arm",
        "machine": "virt",
        "cpu": "cortex-a15",
        "kernel": "zImage.armel",
        "busybox": "busybox.armel",
        "root_dev": "/dev/vda",
        "console": "ttyAMA0",
    },
    "arm": {
        "arch": "armle",
        "qemu": "qemu-system-arm",
        "machine": "virt",
        "cpu": "cortex-a15",
        "kernel": "zImage.armel",
        "busybox": "busybox.armel",
        "root_dev": "/dev/vda",
        "console": "ttyAMA0",
    },
    "aarch64": {
        "arch": "aarch64",
        "qemu": "qemu-system-aarch64",
        "machine": "virt",
        "cpu": "cortex-a53",
        "kernel": "Image.aarch64",
        "busybox": "busybox.aarch64",
        "root_dev": "/dev/vda",
        "console": "ttyAMA0",
    },
}


def find_malta_assets(target_isa: str, kernels_dir: Path | None = None) -> dict[str, Any] | None:
    """Return full-system QEMU + generic Linux kernel + static BusyBox descriptors for target ISA."""
    kdir = kernels_dir or DEFAULT_KERNELS_DIR
    prefix = target_isa.split("_")[0]
    spec = _ARCH_ASSET_MAP.get(prefix)
    if not spec:
        return None
    qemu_path = shutil.which(spec["qemu"])
    kernel_path = kdir / spec["kernel"]
    busybox_path = kdir / spec["busybox"]
    if not qemu_path or not kernel_path.exists():
        return None
    return {
        "arch": spec["arch"],
        "qemu": Path(qemu_path),
        "machine": spec["machine"],
        "cpu": spec["cpu"],
        "kernel": kernel_path,
        "busybox": busybox_path if busybox_path.exists() else Path(),
        "root_dev": spec["root_dev"],
        "console": spec["console"],
    }


def _find_mke2fs() -> str | None:
    for cand in (
        shutil.which("mke2fs"),
        shutil.which("mkfs.ext2"),
        "/sbin/mke2fs",
        "/usr/sbin/mke2fs",
        str(Path.home() / "Android/Sdk/platform-tools/mke2fs"),
    ):
        if cand and Path(cand).exists():
            return cand
    return None


def _unpack_rootfs_blob(blob_bytes: bytes, dest_dir: Path, tmp_dir: Path) -> None:
    """Unpack SquashFS, UBIFS, JFFS2, CPIO, or tar/tar.gz rootfs blob."""
    if blob_bytes[:4] == b"hsqs" or blob_bytes[:4] == b"sqsh":
        unsquashfs = shutil.which("unsquashfs")
        sq_file = tmp_dir / "rootfs.sqfs"
        sq_file.write_bytes(blob_bytes)
        if unsquashfs:
            subprocess.run(
                [
                    unsquashfs, "-no-progress", "-no-xattrs",
                    "-ignore-errors", "-no-exit-code",
                    "-d", str(dest_dir), str(sq_file),
                ],
                capture_output=True, timeout=30, check=False,
            )
        if not dest_dir.exists() or not any(dest_dir.iterdir()):
            if dest_dir.exists():
                shutil.rmtree(dest_dir)
            SquashFSv4Reader(blob_bytes).extract_to(dest_dir)
        return

    if blob_bytes[:4] == UBIFS_NODE_MAGIC:
        extract_ubifs_to_dir(blob_bytes, dest_dir)
        return

    if blob_bytes[:2] in (b"\x85\x19", b"\x19\x85"):
        endian = "<" if blob_bytes[:2] == b"\x85\x19" else ">"
        extract_jffs2_to_dir(blob_bytes, dest_dir, endian=endian)
        return
    jffs2_hit = find_jffs2_start(blob_bytes[:65536])
    if jffs2_hit is not None:
        extract_jffs2_to_dir(blob_bytes[jffs2_hit[0] :], dest_dir, endian=jffs2_hit[1])
        return

    if blob_bytes[:6] in (b"070701", b"070702"):
        extract_cpio_newc_to_dir(blob_bytes, dest_dir)
        return

    # Support tar / tar.gz / tar.xz rootfs archives safely (reject path traversal & devices)
    try:
        tf = tarfile.open(fileobj=io.BytesIO(blob_bytes), mode="r:*")
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise RuntimeError(f"Unsupported rootfs blob format for full-system boot: {exc}") from exc

    dest_dir.mkdir(parents=True, exist_ok=True)
    resolved_root = dest_dir.resolve()
    with tf:
        for member in tf.getmembers():
            if member.isdev() or member.isfifo():
                continue
            rel = member.name.lstrip("./")
            if not rel or ".." in Path(rel).parts:
                continue
            target = (dest_dir / rel).resolve()
            if resolved_root not in target.parents and target != resolved_root:
                continue
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                fh = tf.extractfile(member)
                if fh is not None:
                    target.write_bytes(fh.read())
                    try:
                        target.chmod(member.mode & 0o777)
                    except OSError:
                        pass
            elif member.issym():
                target.parent.mkdir(parents=True, exist_ok=True)
                if not target.exists() and not target.is_symlink():
                    try:
                        target.symlink_to(member.linkname)
                    except OSError:
                        pass


def _detect_service_launch_cmd(root_dir: Path) -> tuple[str, str]:
    """Return (binary_path, launch_command) for standard embedded Linux HTTP/network daemons."""
    def _has_bin(rel: str) -> bool:
        p = root_dir / rel.lstrip("/")
        return p.exists() or p.is_symlink()

    if _has_bin("usr/sbin/uhttpd"):
        docroot = "/www" if (root_dir / "www").exists() else "/"
        return "/usr/sbin/uhttpd", f"/usr/sbin/uhttpd -f -h {docroot} -p 0.0.0.0:80"
    if _has_bin("usr/sbin/nginx") and (root_dir / "etc/nginx/nginx.conf").exists():
        return "/usr/sbin/nginx", "/usr/sbin/nginx -g 'daemon off;'"
    if _has_bin("usr/sbin/lighttpd") and (root_dir / "etc/lighttpd/lighttpd.conf").exists():
        return "/usr/sbin/lighttpd", "/usr/sbin/lighttpd -D -f /etc/lighttpd/lighttpd.conf"
    for cand in ("/usr/bin/httpd", "/usr/sbin/httpd", "/bin/httpd", "/sbin/httpd"):
        if _has_bin(cand):
            p = root_dir / cand.lstrip("/")
            if p.is_symlink() and "busybox" in str(os.readlink(p)):
                docroot = "/var/www" if (root_dir / "var/www").exists() else ("/www" if (root_dir / "www").exists() else "/")
                return cand, f"{cand} -f -p 80 -h {docroot}"
            return cand, cand
    for cand in ("/usr/sbin/mini_httpd", "/usr/sbin/boa", "/usr/bin/goahead", "/bin/goahead"):
        if _has_bin(cand):
            return cand, cand
    return "", ""


def _prepare_full_system_rootfs(
    root_dir: Path,
    busybox_src: Path,
    interactive: bool,
    nvram_defaults: dict[str, Any],
    watch_sinks: bool = False,
    expose_port: int | None = None,
    collect_runtime_inventory: bool = False,
    hold_for_probes: bool = False,
) -> tuple[bool, list[str], str]:
    """Prepare writable directories, NVRAM stubs, optional sentinel, BusyBox, and /.apate_init."""
    injected_busybox = False
    notes: list[str] = []

    for d in ("dev", "proc", "sys", "tmp", "var", "var/run", "var/tmp", ".apate", "root"):
        dp = root_dir / d
        # Real Broadcom/NETGEAR firmwares often ship /var or /tmp as dangling symlinks (e.g. var -> /tmp/var)
        if dp.is_symlink() or dp.parent.is_symlink():
            continue
        dp.mkdir(parents=True, exist_ok=True)

    has_native_bb = (root_dir / "bin/busybox").exists()
    apate_bb = root_dir / ".apate/busybox"
    if busybox_src and busybox_src.is_file():
        shutil.copy2(busybox_src, apate_bb)
        apate_bb.chmod(0o755)
        if not has_native_bb:
            injected_busybox = True
            notes.append("SYNTHESIZED(busybox): plugged static BusyBox at /.apate/busybox")

    sh_bin = "/.apate/busybox sh" if apate_bb.exists() else "/bin/sh"
    bb_cmd = "/.apate/busybox" if apate_bb.exists() else "/bin/busybox"
    shebang = f"#!{bb_cmd} sh" if apate_bb.exists() else "#!/bin/sh"
    lan_ip = str(nvram_defaults.get("lan_ipaddr", "192.168.1.1"))

    _seeded, nv_notes = install_nvram_stubs_and_radar(root_dir, nvram_defaults, bb_cmd=bb_cmd)
    notes.extend(nv_notes)

    svc_bin, svc_cmd = _detect_service_launch_cmd(root_dir)
    svc_name = Path(svc_bin).name if svc_bin else ""
    sentinel_launch = ""
    if watch_sinks:
        install_runtime_sentinel(root_dir, bb_cmd=bb_cmd, service_name=svc_name or "httpd")
        sentinel_launch = "/.apate/sentinel.sh &\n"
        notes.append("RUNTIME_SENTINEL: watching target service for child exec, sensitive files, and outbound sockets")

    port_relay_launch = ""
    if expose_port is not None:
        port_relay_launch = (
            f"for vp in /sys/class/virtio-ports/vport*; do "
            f"[ -r \"$vp/dev\" ] || continue; "
            f"vn=\"${{vp##*/}}\"; mm=$({bb_cmd} cat \"$vp/dev\" 2>/dev/null); "
            f"[ -n \"$mm\" ] && [ ! -c \"/dev/$vn\" ] && {bb_cmd} mknod \"/dev/$vn\" c \"${{mm%:*}}\" \"${{mm#*:}}\" 2>/dev/null; "
            f"done\n"
            f"VP_STARTED=0\n"
            f"for vp in /dev/vport0p*; do "
            f"[ -c \"$vp\" ] && VP_STARTED=1 && (while true; do ({bb_cmd} nc 127.0.0.1 {int(expose_port)} <&3 >&3 2>/dev/null) 3<>\"$vp\"; {bb_cmd} sleep 1; done) & "
            f"done\n"
            f"if [ \"$VP_STARTED\" = \"0\" ] && [ -r /sys/class/tty/ttyS1/dev ]; then "
            f"mm=$({bb_cmd} cat /sys/class/tty/ttyS1/dev 2>/dev/null); "
            f"[ -n \"$mm\" ] && [ ! -c /dev/ttyS1 ] && {bb_cmd} mknod /dev/ttyS1 c \"${{mm%:*}}\" \"${{mm#*:}}\" 2>/dev/null; "
            f"{bb_cmd} stty -F /dev/ttyS1 raw -echo 115200 2>/dev/null || true; "
            f"(while true; do ({bb_cmd} nc 127.0.0.1 {int(expose_port)} <&3 >&3 2>/dev/null) 3<>/dev/ttyS1; {bb_cmd} sleep 1; done) & "
            f"fi\n"
        )

    runtime_inventory_run = ""
    if collect_runtime_inventory:
        install_runtime_inventory_collector(root_dir, bb_cmd=bb_cmd)
        runtime_inventory_run = "/.apate/runtime_inventory.sh\n"
        if hold_for_probes and not interactive:
            runtime_inventory_run += f"{bb_cmd} sleep 12\n"
        notes.append("RUNTIME_INVENTORY: collecting live /proc PIDs, listening sockets, and loaded .so libs")

    end_block = (
        f"""
echo "[APATE-SHELL] Dropping into interactive FULL-SYSTEM Linux root shell (type 'exit' or Ctrl-D to leave VM cleanly; Ctrl-A X force-quits QEMU)..."
export PATH=/bin:/sbin:/usr/bin:/usr/sbin:/.apate
export PS1='(apate-vm) \\w # '
{sh_bin}
echo ""
echo "[APATE-SHELL] Shutting down VM cleanly..."
echo 1 >/proc/sys/kernel/sysrq 2>/dev/null || true
echo o >/proc/sysrq-trigger 2>/dev/null || true
echo b >/proc/sysrq-trigger 2>/dev/null || true
{bb_cmd} reboot -f 2>/dev/null || {bb_cmd} poweroff -f 2>/dev/null || exit 0
"""
        if interactive
        else f"""
echo "[APATE-BOOT-COMPLETE]"
echo 1 >/proc/sys/kernel/sysrq 2>/dev/null || true
echo b >/proc/sysrq-trigger 2>/dev/null || true
{bb_cmd} reboot -f 2>/dev/null || {bb_cmd} poweroff -f 2>/dev/null || exit 0
"""
    )

    init_script = f"""{shebang}
unset LD_PRELOAD
export PATH=/.apate:/bin:/sbin:/usr/bin:/usr/sbin
{bb_cmd} mount -t proc proc /proc 2>/dev/null
{bb_cmd} mount -t sysfs sysfs /sys 2>/dev/null
{bb_cmd} mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
{bb_cmd} mount -t tmpfs tmpfs /tmp 2>/dev/null || true
{bb_cmd} mount -t tmpfs tmpfs /var 2>/dev/null || true
{bb_cmd} mkdir -p /var/run /var/tmp /dev/pts

[ -c /dev/null ] || {bb_cmd} mknod /dev/null c 1 3 2>/dev/null
[ -c /dev/zero ] || {bb_cmd} mknod /dev/zero c 1 5 2>/dev/null
[ -c /dev/urandom ] || {bb_cmd} mknod /dev/urandom c 1 9 2>/dev/null
[ -c /dev/console ] || {bb_cmd} mknod /dev/console c 5 1 2>/dev/null
[ -c /dev/nvram ] || {bb_cmd} mknod /dev/nvram c 1 5 2>/dev/null
[ -c /dev/gpio ] || {bb_cmd} mknod /dev/gpio c 1 5 2>/dev/null
[ -c /dev/ar7100_flash_chrdev ] || {bb_cmd} mknod /dev/ar7100_flash_chrdev c 1 5 2>/dev/null
[ -b /dev/mtdblock0 ] || {bb_cmd} mknod /dev/mtdblock0 b 31 0 2>/dev/null
{sentinel_launch}

echo ""
echo "============================================================"
echo "[APATE-M3] ROOTFS_MOUNTED ($({bb_cmd} uname -a))"
echo "[APATE-M4] INIT_RUNNING (uid=$({bb_cmd} id -u))"
echo "============================================================"

{bb_cmd} ifconfig lo 127.0.0.1 up 2>/dev/null || true
{bb_cmd} ifconfig eth0 {lan_ip} netmask 255.255.255.0 up 2>/dev/null || true
echo "[APATE-M5] NETWORK_READY (lo=127.0.0.1 eth0={lan_ip})"

echo "[APATE-ROOTFS] ls /:"
{bb_cmd} ls /

if [ -x /sbin/ubusd ]; then
    /sbin/ubusd >/tmp/apate_ubusd.log 2>&1 &
    {bb_cmd} sleep 1
fi

if [ -n "{svc_bin}" ] && [ -x "{svc_bin}" ]; then
    echo "[APATE-SERVICE] Launching: {svc_cmd}"
    {svc_cmd} >/tmp/apate_service.log 2>&1 &
    HPID=$!
    {bb_cmd} sleep 2
    SVC_ALIVE=""
    if {bb_cmd} kill -0 $HPID 2>/dev/null; then
        SVC_ALIVE="$HPID"
    elif [ -n "{svc_name}" ]; then
        SVC_ALIVE=$({bb_cmd} pidof {svc_name} 2>/dev/null | {bb_cmd} awk '{{print $1}}' || true)
    fi
    if [ -z "$SVC_ALIVE" ] && [ "{svc_cmd}" != "{svc_bin}" ]; then
        echo "[APATE-SERVICE] First launch log:"
        {bb_cmd} cat /tmp/apate_service.log 2>/dev/null | {bb_cmd} head -n 10
        echo "[APATE-SERVICE] Retrying bare binary: {svc_bin}"
        {svc_bin} >>/tmp/apate_service.log 2>&1 &
        HPID=$!
        {bb_cmd} sleep 2
        if {bb_cmd} kill -0 $HPID 2>/dev/null; then
            SVC_ALIVE="$HPID"
        elif [ -n "{svc_name}" ]; then
            SVC_ALIVE=$({bb_cmd} pidof {svc_name} 2>/dev/null | {bb_cmd} awk '{{print $1}}' || true)
        fi
    fi
    if [ -n "$SVC_ALIVE" ]; then
        echo "[APATE-M6] TARGET_SERVICE_ALIVE ({svc_bin} pid=$SVC_ALIVE)"
        HTTP_RESP=$({bb_cmd} wget -qO- -T 2 http://127.0.0.1:80/ 2>/dev/null | {bb_cmd} head -c 160 || true)
        if [ -n "$HTTP_RESP" ]; then
            echo "[APATE-M7] LIVE_HTTP_OK (http://127.0.0.1:80 responded)"
        fi
    else
        echo "[APATE-M6-WARN] {svc_bin} exited early; log tail:"
        {bb_cmd} cat /tmp/apate_service.log 2>/dev/null | {bb_cmd} head -n 15
    fi
elif [ -x /usr/sbin/hostapd ]; then
    echo "[APATE-SERVICE] Testing /usr/sbin/hostapd -v ..."
    /usr/sbin/hostapd -v 2>&1 || true
fi
{port_relay_launch}{runtime_inventory_run}{end_block}
"""
    init_path = root_dir / ".apate_init"
    init_path.write_text(init_script, encoding="utf-8")
    init_path.chmod(0o755)
    return injected_busybox, notes, svc_bin


def build_ext2_image(root_dir: Path, out_img: Path, size_mb: int | None = None) -> Path:
    """Create a dynamically sized writable ext2 rootfs image without sudo using `mke2fs -d`."""
    mke2fs = _find_mke2fs()
    if not mke2fs:
        raise RuntimeError(
            "mke2fs not found; install e2fsprogs (sudo apt install e2fsprogs) to pack ext2 rootfs."
        )
    if size_mb is None:
        total_bytes = sum(
            p.stat().st_size for p in root_dir.rglob("*") if p.is_file() and not p.is_symlink()
        )
        size_mb = max(96, int((total_bytes / (1024 * 1024)) * 1.6) + 32)
    with out_img.open("wb") as fh:
        fh.truncate(size_mb * 1024 * 1024)
    proc = subprocess.run(
        [mke2fs, "-q", "-F", "-t", "ext2", "-d", str(root_dir), str(out_img)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"mke2fs failed: {proc.stderr.strip()}")
    return out_img


def execute_full_system_malta(
    experiment_id: str,
    iteration_idx: int,
    plan: ExecutionPlan,
    cas: CASStore,
    target_isa: str,
    timeout_sec: int = 25,
    interactive: bool = False,
    stream_console: bool = True,
    kernels_dir: Path | None = None,
    watch_sinks: bool = False,
    gdb_port: int | None = None,
    expose_port: str | int | None = None,
    proxy_url: str | None = None,
    bridge_channels: int = 4,
    snapshot_dir: Path | None = None,
    runtime_dir: Path | None = None,
    verbose_boot: bool = True,
    collect_runtime_inventory: bool = False,
    live_probe_callback: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
) -> ExecutionAttempt:
    """Boot real QEMU full-system Linux VM (MIPS Malta / ARM32 virt / ARM64 virt) with firmware rootfs."""
    t0 = time.monotonic()
    assets = find_malta_assets(target_isa, kernels_dir)
    if not assets:
        raise RuntimeError(
            f"Generic full-system kernel not found for {target_isa}. "
            "Run `bash workers/kernels/fetch_kernels.sh` to download local kernels."
        )

    primary_blob_ref = next(
        (item.blob_ref for item in plan.scope.execution_closure if item.blob_ref), None
    )
    if not primary_blob_ref:
        raise RuntimeError("No NATIVE component CAS blob found in ExecutionScope closure")

    blob_bytes = cas.get_verified_path(primary_blob_ref).read_bytes()
    milestones: list[Milestone] = []
    telemetry: list[dict[str, Any]] = []
    stamps = [f"SUBSTITUTED_KERNEL_{assets['kernel'].name}", "SYNTHESIZED_NVRAM_STUB"]
    if watch_sinks:
        stamps.append("RUNTIME_SENTINEL_ACTIVE")
    console_lines: list[str] = []
    gdb_bundle: dict[str, Any] | None = None
    snapshot_meta: dict[str, Any] | None = None
    bridge_meta: dict[str, Any] | None = None
    pcap_sha: str | None = None

    resolved_proxy: str | None = resolve_proxy_url(proxy_url) if proxy_url else None
    host_bind_port: int | None = None
    guest_target_port: int | None = None
    if expose_port is not None:
        host_bind_port, guest_target_port = parse_expose_spec(expose_port)
    elif resolved_proxy is not None or (live_probe_callback is not None and not interactive):
        host_bind_port, guest_target_port = 0, 80

    with tempfile.TemporaryDirectory(prefix=f"apate-vm-{experiment_id}-") as tmpdir:
        tmp_path = Path(tmpdir)
        root_dir = tmp_path / "rootfs"
        _unpack_rootfs_blob(blob_bytes, root_dir, tmp_path)

        injected_bb, notes, svc_bin = _prepare_full_system_rootfs(
            root_dir=root_dir,
            busybox_src=assets["busybox"],
            interactive=interactive,
            nvram_defaults=plan.base_config.get("nvram", {}),
            watch_sinks=watch_sinks,
            expose_port=guest_target_port,
            collect_runtime_inventory=collect_runtime_inventory,
            hold_for_probes=live_probe_callback is not None,
        )
        if injected_bb:
            stamps.append("SYNTHESIZED_BUSYBOX_SHELL")

        ext2_img = build_ext2_image(root_dir, tmp_path / "rootfs.ext2")
        disk_path = ext2_img
        disk_fmt = "raw"
        qmp_sock: Path | None = None
        if snapshot_dir is not None and shutil.which("qemu-img"):
            snapshot_dir.mkdir(parents=True, exist_ok=True)
            base_copy = snapshot_dir / f"{experiment_id}_base.ext2"
            shutil.copy2(ext2_img, base_copy)
            overlay_qcow2 = snapshot_dir / f"{experiment_id}_snap.qcow2"
            subprocess.run(
                [
                    "qemu-img", "create", "-f", "qcow2",
                    "-b", str(base_copy), "-F", "raw", str(overlay_qcow2),
                ],
                capture_output=True, check=False,
            )
            if overlay_qcow2.exists():
                disk_path = overlay_qcow2
                disk_fmt = "qcow2"
                # Keep Unix socket path strictly under Linux sockaddr_un 108-byte limit
                qmp_sock = tmp_path / "qmp.sock"
                if qmp_sock.exists():
                    qmp_sock.unlink()

        klog = 7 if verbose_boot else 4
        if assets["machine"] == "virt":
            append_str = (
                f"root={assets['root_dev']} rootfstype=ext2 rw rootwait "
                f"console={assets['console']} earlycon init=/.apate_init loglevel={klog} panic=1"
            )
            cmd = [
                str(assets["qemu"]),
                "-M",
                "virt",
                "-cpu",
                assets["cpu"] or "cortex-a15",
                "-m",
                "256",
                "-kernel",
                str(assets["kernel"]),
                "-drive",
                f"file={disk_path},format={disk_fmt},if=virtio",
                "-append",
                append_str,
                "-nographic",
                "-no-reboot",
                "-nic",
                "none",
            ]
        else:
            append_str = (
                f"root={assets['root_dev']} rootfstype=ext2 rw "
                f"console={assets['console']} init=/.apate_init nokaslr firmadyne.syscall=0 loglevel={klog} panic=1"
            )
            cmd = [
                str(assets["qemu"]),
                "-M",
                "malta",
                "-m",
                "256",
                "-kernel",
                str(assets["kernel"]),
                "-drive",
                f"file={disk_path},format={disk_fmt},if=ide",
                "-append",
                append_str,
                "-nographic",
                "-no-reboot",
                "-nic",
                "none",
            ]

        if gdb_port is not None:
            cmd.extend(["-gdb", f"tcp:127.0.0.1:{gdb_port}"])
            gdb_bundle = build_gdb_attach_bundle(
                target_isa=target_isa,
                gdb_port=gdb_port,
                runtime_dir=runtime_dir or tmp_path,
                sysroot_hint=root_dir if interactive else None,
                service_bin=svc_bin or None,
            )
            stamps.append(f"GDB_STUB_127_0_0_1_{gdb_port}")

        if qmp_sock is not None:
            cmd.extend(["-qmp", f"unix:{qmp_sock},server=on,wait=off"])

        bridge: LocalPortBridge | None = None
        pcap_file: Path | None = None
        if guest_target_port is not None and host_bind_port is not None:
            fwd_socks: list[Path] = []
            if assets["machine"] == "virt":
                n_ch = max(1, min(bridge_channels, 8))
                cmd.extend(["-device", f"virtio-serial-pci,id=apatevs0,max_ports={n_ch + 2}"])
                for ch_i in range(n_ch):
                    fsock = tmp_path / f"fwd{ch_i}.sock"
                    fwd_socks.append(fsock)
                    cmd.extend(
                        [
                            "-chardev", f"socket,id=apatefwd{ch_i},path={fsock},server=on,wait=off",
                            "-device", f"virtserialport,bus=apatevs0.0,chardev=apatefwd{ch_i},name=apate.fwd{ch_i}",
                        ]
                    )
                transport_label = "multi-virtio-serial-zero-slirp"
            else:
                n_ch = 1
                fsock = tmp_path / "fwd0.sock"
                fwd_socks.append(fsock)
                # Avoid `-nographic` + `-serial stdio` conflict in QEMU Malta:
                # replace `-nographic` with `-display none` + explicit serial0 (console) and serial1 (bridge)
                if "-nographic" in cmd:
                    cmd.remove("-nographic")
                cmd.extend(["-display", "none"])
                if interactive:
                    cmd.extend(["-serial", "mon:stdio"])
                else:
                    cmd.extend(["-monitor", "none", "-serial", "stdio"])
                cmd.extend(["-serial", f"unix:{fsock},server=on,wait=off"])
                transport_label = "uart-ttyS1-zero-slirp"
            pcap_file = (runtime_dir or tmp_path) / f"{experiment_id}_port{guest_target_port}.pcap"
            bridge = LocalPortBridge(
                guest_unix_sock=fwd_socks,
                host_port=host_bind_port,
                guest_port=guest_target_port,
                pcap_path=pcap_file,
            )
            bound = bridge.start()
            proxy_reachable = (
                check_local_proxy_reachable(resolved_proxy) if resolved_proxy else None
            )
            bridge_meta = {
                "host_listen": f"127.0.0.1:{bound}",
                "target_url": f"http://127.0.0.1:{bound}/",
                "guest_port": guest_target_port,
                "channels": n_ch,
                "transport": transport_label,
                "pcap_path": str(pcap_file),
                "proxy_url": resolved_proxy,
                "proxy_reachable": proxy_reachable,
                "curl_example": (
                    f"curl -x {resolved_proxy} http://127.0.0.1:{bound}/"
                    if resolved_proxy
                    else f"curl http://127.0.0.1:{bound}/"
                ),
            }
            stamps.append(f"LOCAL_PORT_BRIDGE_{bound}_TO_{guest_target_port}")
            if resolved_proxy:
                stamps.append(f"PROXY_INTEGRATION_{resolved_proxy}")

        if interactive:
            if gdb_bundle:
                print(f"  [APATE-GDB] Attach with: {gdb_bundle['attach_command']}", flush=True)
            if bridge_meta:
                print(
                    f"  [APATE-BRIDGE] Zero-SLIRP {bridge_meta['channels']}-channel bridge on "
                    f"{bridge_meta['host_listen']} -> guest:{bridge_meta['guest_port']} "
                    f"(PCAP: {bridge_meta['pcap_path']})",
                    flush=True,
                )
                if bridge_meta.get("proxy_url"):
                    pstate = "LISTENING" if bridge_meta.get("proxy_reachable") else "NOT_DETECTED"
                    print(
                        f"  [APATE-PROXY] Target: {bridge_meta['target_url']} | "
                        f"Proxy: {bridge_meta['proxy_url']} ({pstate}) | "
                        f"Test: {bridge_meta['curl_example']}",
                        flush=True,
                    )
            milestones.extend(
                [
                    Milestone.M1_CPU_EXEC,
                    Milestone.M2_KERNEL_BOOT,
                    Milestone.M3_ROOTFS_MOUNT,
                    Milestone.M4_INIT_RUNNING,
                ]
            )
            try:
                subprocess.run(cmd, check=False)
            finally:
                if bridge is not None:
                    pkts = bridge.stop()
                    if bridge_meta is not None:
                        bridge_meta["packets_captured"] = pkts
                    if pcap_file is not None and pcap_file.exists():
                        pcap_sha, _ = cas.put_bytes(
                            pcap_file.read_bytes(),
                            blob_type="network_pcap",
                            origin_experiment_id=experiment_id,
                        )
                        if bridge_meta is not None:
                            bridge_meta["pcap_cas_sha256"] = pcap_sha
            exit_status = "FULL_SYSTEM_INTERACTIVE_SESSION"
        else:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            assert proc.stdout is not None
            fd = proc.stdout.fileno()
            deadline = time.monotonic() + timeout_sec
            pending_buf = b""
            stop_requested = False
            live_bridge_probe_results: dict[str, Any] | None = None

            def _process_line(clean: str) -> None:
                nonlocal stop_requested, snapshot_meta, live_bridge_probe_results
                console_lines.append(clean)
                if stream_console:
                    print(f"  [vm] {clean}", flush=True)
                if "Linux version " in clean:
                    if Milestone.M1_CPU_EXEC not in milestones:
                        milestones.append(Milestone.M1_CPU_EXEC)
                    if Milestone.M2_KERNEL_BOOT not in milestones:
                        milestones.append(Milestone.M2_KERNEL_BOOT)
                if "[APATE-M3]" in clean:
                    for m in (
                        Milestone.M1_CPU_EXEC,
                        Milestone.M2_KERNEL_BOOT,
                        Milestone.M3_ROOTFS_MOUNT,
                    ):
                        if m not in milestones:
                            milestones.append(m)
                if "[APATE-M4]" in clean and Milestone.M4_INIT_RUNNING not in milestones:
                    milestones.append(Milestone.M4_INIT_RUNNING)
                if "[APATE-M5]" in clean and Milestone.M5_NETWORK_READY not in milestones:
                    milestones.append(Milestone.M5_NETWORK_READY)
                if "[APATE-M6]" in clean and Milestone.M6_TARGET_SERVICE_ALIVE not in milestones:
                    milestones.append(Milestone.M6_TARGET_SERVICE_ALIVE)
                    if qmp_sock is not None and qmp_sock.exists() and snapshot_meta is None:
                        try:
                            mgr = QmpSnapshotManager(qmp_sock)
                            snap_res = mgr.save_snapshot("apate_ready")
                            snapshot_meta = {
                                "snapshot_name": "apate_ready",
                                "qcow2_path": str(disk_path),
                                "qmp_result": snap_res,
                            }
                            stamps.append("VM_SNAPSHOT_SAVED_apate_ready")
                        except Exception as exc:
                            snapshot_meta = {"error": str(exc)}
                if "[APATE-M7]" in clean and Milestone.M7_OBJECTIVE_PROBED not in milestones:
                    milestones.append(Milestone.M7_OBJECTIVE_PROBED)
                if (
                    "[APATE-RT-END]" in clean
                    and live_probe_callback is not None
                    and live_bridge_probe_results is None
                    and bridge_meta is not None
                ):
                    rt_now = parse_runtime_inventory_from_console("\n".join(console_lines))
                    try:
                        live_bridge_probe_results = live_probe_callback(
                            f"http://{bridge_meta['host_listen']}",
                            rt_now,
                        )
                        stamps.append("LIVE_BRIDGE_PROBED")
                        if (
                            isinstance(live_bridge_probe_results, dict)
                            and (live_bridge_probe_results.get("bridge_verification") or {}).get("reachable")
                            and Milestone.M7_OBJECTIVE_PROBED not in milestones
                        ):
                            milestones.append(Milestone.M7_OBJECTIVE_PROBED)
                    except Exception as exc:
                        live_bridge_probe_results = {"error": str(exc)}
                    stop_requested = True
                if "[APATE-BOOT-COMPLETE]" in clean:
                    if qmp_sock is not None and qmp_sock.exists() and snapshot_meta is None:
                        try:
                            mgr = QmpSnapshotManager(qmp_sock)
                            snap_res = mgr.save_snapshot("apate_ready")
                            snapshot_meta = {
                                "snapshot_name": "apate_ready",
                                "qcow2_path": str(disk_path),
                                "qmp_result": snap_res,
                            }
                            stamps.append("VM_SNAPSHOT_SAVED_apate_ready")
                        except Exception as exc:
                            snapshot_meta = {"error": str(exc)}
                    stop_requested = True

            try:
                while not stop_requested:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        break
                    ready, _, _ = select.select([fd], [], [], min(0.25, rem))
                    if ready:
                        chunk = os.read(fd, 4096)
                        if not chunk:
                            break
                        pending_buf += chunk
                        while b"\n" in pending_buf:
                            raw_line, pending_buf = pending_buf.split(b"\n", 1)
                            _process_line(raw_line.decode("utf-8", errors="replace").rstrip("\r"))
                            if stop_requested:
                                break
                    elif proc.poll() is not None:
                        break
                if pending_buf:
                    _process_line(pending_buf.decode("utf-8", errors="replace").rstrip("\r"))
            finally:
                if bridge is not None:
                    pkts = bridge.stop()
                    if bridge_meta is not None:
                        bridge_meta["packets_captured"] = pkts
                    if pcap_file is not None and pcap_file.exists():
                        pcap_sha, _ = cas.put_bytes(
                            pcap_file.read_bytes(),
                            blob_type="network_pcap",
                            origin_experiment_id=experiment_id,
                        )
                        if bridge_meta is not None:
                            bridge_meta["pcap_cas_sha256"] = pcap_sha
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=2)
                proc.stdout.close()

            if Milestone.M7_OBJECTIVE_PROBED in milestones:
                exit_status = "FULL_SYSTEM_LIVE_HTTP_VERIFIED"
            elif Milestone.M6_TARGET_SERVICE_ALIVE in milestones:
                exit_status = "FULL_SYSTEM_SERVICE_ALIVE"
            elif Milestone.M4_INIT_RUNNING in milestones:
                exit_status = "FULL_SYSTEM_BOOTED_SHELL_READY"
            elif Milestone.M2_KERNEL_BOOT in milestones:
                exit_status = "FAILED_M3_ROOTFS_MOUNT"
            else:
                exit_status = "FAILED_M2_KERNEL_BOOT"

    console_text = "\n".join(console_lines)
    radar_hits, sentinel_alerts = parse_radar_and_sentinel_from_console(console_text)
    runtime_inventory = (
        parse_runtime_inventory_from_console(console_text)
        if collect_runtime_inventory
        else None
    )
    if runtime_inventory and runtime_inventory.get("collected"):
        stamps.append("RUNTIME_INVENTORY_COLLECTED")
    console_sha, _ = cas.put_bytes(
        console_text.encode("utf-8", errors="replace"),
        blob_type="full_system_boot_console",
        origin_experiment_id=experiment_id,
    )
    telemetry.append(
        {
            "ts": round(time.monotonic() - t0, 4),
            "milestone": milestones[-1].value if milestones else "M1_CPU_EXEC",
            "event": "full_system_vm_boot",
            "machine": assets["machine"],
            "kernel": assets["kernel"].name,
            "injected_busybox": injected_bb,
            "notes": notes,
            "console_lines_count": len(console_lines),
            "missing_dependency_radar": radar_hits,
            "sentinel_alerts": sentinel_alerts,
            "runtime_inventory": runtime_inventory,
            "live_bridge_probe_results": live_bridge_probe_results if not interactive else None,
            "gdb_bundle": gdb_bundle,
            "port_bridge": bridge_meta,
            "snapshot": snapshot_meta,
            "stderr": console_text[-1500:],
        }
    )

    return ExecutionAttempt(
        attempt_id=new_id("att"),
        experiment_id=experiment_id,
        iteration_idx=iteration_idx,
        plan_ref=plan.plan_id,
        vm_profile=f"qemu-system-{assets['machine']}-256m",
        isolation_tier_used=IsolationTier.TIER_S1_KVM_VM,
        milestones_reached=milestones,
        exit_status=exit_status,
        console_blob_ref=console_sha,
        wall_time_sec=round(time.monotonic() - t0, 4),
        policy_stamps=stamps,
        telemetry_events=telemetry,
    )
