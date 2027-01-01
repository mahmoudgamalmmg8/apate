"""Guest-side Firmware Extraction & Decomposition Agent (runs inside Tier S1 Analysis VM).

Inspects raw firmware bytes, computes fast Shannon entropy, identifies multi-component regions
(TP-Link headers, ALL U-Boot uImages, SquashFS v4.0 superblocks + safe guest rootfs inspection,
tar/cpio/gzip/xz, DTB, ELF binaries, vendor .ko modules, radio/MCU blobs), detects init scripts,
network daemons, and NVRAM hints, enforces symlink/bomb safety, and emits framed Artifact Broker
messages (FRAME_BLOB per component + FRAME_METADATA_JSON + FRAME_END).
"""

from __future__ import annotations

import hashlib
import io
import json
import lzma
import math
import os
import re
import shutil
import struct
import subprocess
import tarfile
import tempfile
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from apate.analysis.elf_inspector import inspect_elf_bytes
from apate.brokers.artifact_broker import (
    FRAME_BLOB,
    FRAME_END,
    FRAME_METADATA_JSON,
    encode_frame,
)
from apate.guest.fs_unpackers import (
    UBIFS_NODE_MAGIC,
    VendorDecryptorRegistry,
    detect_ext2_superblock,
    detect_fit_image,
    extract_cpio_newc_to_dir,
    extract_jffs2_to_dir,
    extract_ubifs_to_dir,
    find_jffs2_start,
)
from apate.guest.sqfs_lzma import SquashFSv4Reader
from apate.guest.ubi_extract import UBI_EC_MAGIC, extract_ubi_volumes

UIMAGE_MAGIC = b"\x27\x05\x19\x56"
SQUASHFS_LE_MAGIC = b"hsqs"
SQUASHFS_BE_MAGIC = b"sqsh"
TPLINK_V1_MARKER = b"TP-LINK Technologies"
DTB_MAGIC = b"\xd0\x0d\xfe\xed"
ELF_MAGIC = b"\x7fELF"

_UIMAGE_ARCH_MAP = {
    2: "arm",
    3: "x86",
    5: "mips",
    7: "ppc",
    22: "aarch64",
    26: "riscv",
}

_UIMAGE_TYPE_MAP = {
    1: "standalone",
    2: "kernel",
    3: "ramdisk",
    4: "multi",
    5: "firmware",
    6: "script",
    7: "filesystem",
}

_SQFS_COMP_MAP = {
    1: "gzip",
    2: "lzma",
    3: "lzo",
    4: "xz",
    5: "lz4",
    6: "zstd",
}

_NVRAM_KEY_RE = re.compile(rb"nvram_get\s*\(\s*[\"']([A-Za-z0-9_.-]{2,48})[\"']")
_RADIO_FW_RE = re.compile(r"(rt2860|mt76|ath9k|ath10k|brcmfmac|iwlwifi|qca|art).*\.(bin|fw|eeprom)$", re.I)
_SERVICE_RE = re.compile(
    r"^(?:usr/)?(?:s?bin)/(httpd|uhttpd|lighttpd|boa|goahead|mini_httpd|nginx|dropbear|telnetd|sshd|dnsmasq|upnpd|miniupnpd|cwmp|tr069|snmpd)$"
)


def shannon_entropy(data: bytes) -> float:
    """Fast C-level Shannon entropy in bits/byte (0.0 .. 8.0)."""
    n = len(data)
    if n == 0:
        return 0.0
    ent = 0.0
    for byte_val in range(256):
        c = data.count(byte_val)
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def analyze_entropy_blocks(data: bytes, block_size: int = 16384) -> dict[str, Any]:
    if not data:
        return {"overall": 0.0, "max_block": 0.0, "min_block": 0.0, "high_entropy_ratio": 0.0}
    overall = shannon_entropy(data)
    blocks = [
        shannon_entropy(data[i : i + block_size]) for i in range(0, len(data), block_size)
    ]
    high = sum(1 for e in blocks if e >= 7.85)
    return {
        "overall": round(overall, 4),
        "max_block": round(max(blocks), 4),
        "min_block": round(min(blocks), 4),
        "high_entropy_ratio": round(high / len(blocks), 4),
        "block_count": len(blocks),
    }


def _parse_uimage_header(data: bytes, offset: int) -> dict[str, Any] | None:
    if offset + 64 > len(data) or data[offset : offset + 4] != UIMAGE_MAGIC:
        return None
    _magic, _hcrc, ts, size, load_addr, ep, _dcrc, os_id, arch_id, img_type, comp_id = (
        struct.unpack_from(">IIIIIIIBBBB", data, offset)
    )
    if size == 0 or offset + 64 + size > len(data) + 64:
        return None
    if arch_id not in _UIMAGE_ARCH_MAP or img_type not in _UIMAGE_TYPE_MAP:
        return None
    name = data[offset + 32 : offset + 64].split(b"\x00", 1)[0].decode("ascii", errors="replace")
    return {
        "offset": offset,
        "size": size,
        "timestamp": ts,
        "load_address": hex(load_addr),
        "entry_point": hex(ep),
        "os_id": os_id,
        "arch": _UIMAGE_ARCH_MAP[arch_id],
        "img_type": img_type,
        "img_type_name": _UIMAGE_TYPE_MAP[img_type],
        "comp_id": comp_id,
        "name": name,
    }


def _find_all_uimages(data: bytes) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    pos = 0
    while len(found) < 16:
        idx = data.find(UIMAGE_MAGIC, pos)
        if idx == -1:
            break
        info = _parse_uimage_header(data, idx)
        if info is not None:
            found.append(info)
            pos = idx + 64
        else:
            pos = idx + 4
    return found


def _parse_tplink_v1_header(data: bytes) -> dict[str, Any] | None:
    if len(data) < 512 or data[4:24] != TPLINK_V1_MARKER:
        return None
    ver_str = data[24:60].split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
    fw_ver = data[0x98:0xB8].split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
    hw_id, hw_rev = struct.unpack_from(">II", data, 0x40)
    k_load, k_entry, k_ofs, k_len, r_ofs, r_len = struct.unpack_from(">IIIIII", data, 0x78)
    return {
        "vendor": "TP-LINK Technologies",
        "header_version": ver_str,
        "firmware_version": fw_ver,
        "hw_id": hex(hw_id),
        "hw_rev": hex(hw_rev),
        "kernel_load_addr": hex(k_load),
        "kernel_entry_addr": hex(k_entry),
        "kernel_offset": hex(k_ofs),
        "kernel_len": k_len,
        "rootfs_offset": hex(r_ofs),
        "rootfs_len": r_len,
    }


def _parse_squashfs_superblock(data: bytes, offset: int, endian: str) -> dict[str, Any] | None:
    if offset + 96 > len(data):
        return None
    inodes, mkfs_t, blk_sz, _frags, comp_id, _blk_log, _flags, _no_ids, maj, minr, _ri, bytes_used = (
        struct.unpack_from(f"{endian}IIIIHHHHHHQQ", data, offset + 4)
    )
    if maj != 4 or bytes_used == 0 or bytes_used > len(data) - offset + 4096:
        return None
    try:
        mkfs_iso = datetime.fromtimestamp(mkfs_t, tz=UTC).isoformat() if mkfs_t > 0 else None
    except (OverflowError, OSError, ValueError):
        mkfs_iso = None
    return {
        "offset": offset,
        "version": f"{maj}.{minr}",
        "endianness": "le" if endian == "<" else "be",
        "inodes": inodes,
        "block_size": blk_sz,
        "compression": _SQFS_COMP_MAP.get(comp_id, f"comp_{comp_id}"),
        "bytes_used": min(bytes_used, len(data) - offset),
        "mkfs_time_iso": mkfs_iso,
    }


def _inspect_directory_tree(
    root_dir: Path,
    max_files: int = 8192,
    max_scan_bytes: int = 32 * 1024 * 1024,
) -> dict[str, Any]:
    """Scan an unpacked rootfs directory inside the guest with strict bounds."""
    files: list[str] = []
    elf_samples: list[dict[str, Any]] = []
    init_candidates: list[str] = []
    services: list[str] = []
    kernel_modules: list[str] = []
    radio_blobs: list[str] = []
    nvram_set: set[str] = set()
    config_files: list[str] = []
    symlink_warnings: list[dict[str, str]] = []
    total_scanned = 0

    for dirpath, _dirnames, filenames in os.walk(root_dir, followlinks=False):
        for fname in sorted(filenames):
            if len(files) >= max_files:
                break
            full = Path(dirpath) / fname
            rel = str(full.relative_to(root_dir))
            if full.is_symlink():
                try:
                    target = os.readlink(full)
                    if ".." in target or target.startswith("/etc/passwd"):
                        symlink_warnings.append({"name": rel, "linkname": target})
                except OSError:
                    pass
                continue
            if not full.is_file():
                continue

            files.append(rel)
            if rel in {"sbin/init", "etc/preinit", "etc/init.d/rcS", "bin/busybox", "etc/rc.d/rcS"}:
                init_candidates.append(f"/{rel}")
            if _SERVICE_RE.search(rel):
                services.append(f"/{rel}")
            if rel.endswith(".ko"):
                kernel_modules.append(f"/{rel}")
            if _RADIO_FW_RE.search(rel):
                radio_blobs.append(f"/{rel}")
            if rel in {"etc/passwd", "etc/shadow", "etc/inittab"} or rel.startswith("etc/config/"):
                config_files.append(f"/{rel}")

            if total_scanned >= max_scan_bytes:
                continue
            try:
                fsize = full.stat().st_size
                read_len = min(fsize, 256 * 1024)
                with full.open("rb") as fh:
                    content = fh.read(read_len)
                total_scanned += len(content)
            except OSError:
                continue

            # Sample ELF ISA strictly from standard Linux userspace binary/library paths
            # (skipping kernel modules and Wi-Fi/DSP coprocessor firmware blobs like /athwlan.out or /lib/firmware/*)
            in_userspace_exec_dir = rel.startswith(
                ("bin/", "sbin/", "usr/bin/", "usr/sbin/", "lib/", "usr/lib/")
            ) and not rel.startswith("lib/firmware/")
            if (
                content[:4] == ELF_MAGIC
                and in_userspace_exec_dir
                and not rel.endswith((".ko", ".out", ".fw"))
                and len(elf_samples) < 12
            ):
                elf = inspect_elf_bytes(content)
                if elf is not None:
                    elf_samples.append(
                        {
                            "path": f"/{rel}",
                            "sha256": hashlib.sha256(content).hexdigest(),
                            "elf": elf.to_dict(),
                        }
                    )
            for match in _NVRAM_KEY_RE.findall(content):
                nvram_set.add(match.decode("ascii", errors="ignore"))

    return {
        "files": files,
        "elf_samples": elf_samples,
        "init_candidates": sorted(set(init_candidates)),
        "web_services": sorted(set(services)),
        "kernel_modules": sorted(set(kernel_modules)),
        "radio_blobs": sorted(set(radio_blobs)),
        "config_files": sorted(set(config_files)),
        "nvram_keys": sorted(nvram_set),
        "symlink_warnings": symlink_warnings,
    }


def _extract_embedded_initramfs_from_uimages(
    raw_firmware: bytes,
    max_expanded_bytes: int = 48 * 1024 * 1024,
) -> tuple[bytes, str] | None:
    """Decompress Linux uImage kernel payloads and locate an embedded CPIO initramfs.

    Supports standard Linux kernel initramfs formats (uncompressed CPIO newc `070701`,
    gzip, xz, and LZMA_ALONE streaming initramfs with `0xffffffffffffffff` size).
    """
    import gzip
    import lzma
    import zlib

    pos = 0
    tried = 0
    while tried < 4:
        uoff = raw_firmware.find(UIMAGE_MAGIC, pos)
        if uoff == -1 or uoff + 64 >= len(raw_firmware):
            break
        pos = uoff + 4
        tried += 1
        ih_size, _ld, _ep, _dcrc, _os, _arch, ih_type, ih_comp = struct.unpack_from(
            ">IIIIBBBB", raw_firmware, uoff + 12
        )
        if ih_type != 2 or ih_size < 65536 or uoff + 64 + ih_size > len(raw_firmware) + 64:
            continue
        payload = raw_firmware[uoff + 64 : min(len(raw_firmware), uoff + 64 + ih_size)]
        try:
            if ih_comp == 3:  # LZMA
                dec = lzma.LZMADecompressor().decompress(payload, max_length=max_expanded_bytes)
            elif ih_comp == 1:  # GZIP
                dec = gzip.decompress(payload)[:max_expanded_bytes]
            elif ih_comp == 0:  # NONE
                dec = payload
            else:
                continue
        except Exception:
            continue

        # 1. Check for embedded streaming LZMA_ALONE initramfs (dict + 8B 0xff size)
        marker = b"\xff\xff\xff\xff\xff\xff\xff\xff"
        mpos = 0
        while True:
            mi = dec.find(marker, mpos)
            if mi == -1:
                break
            mpos = mi + 8
            if mi < 5:
                continue
            cand = mi - 5
            props = dec[cand]
            dict_sz = struct.unpack_from("<I", dec, cand + 1)[0]
            if props <= 0xE0 and 4096 <= dict_sz <= 64 * 1024 * 1024 and (dict_sz & (dict_sz - 1)) == 0:
                try:
                    inner = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE).decompress(
                        dec[cand:], max_length=max_expanded_bytes
                    )
                    if inner.startswith(b"070701") and len(inner) >= 4096:
                        return inner, f"uImage@0x{uoff:x}:lzma_initramfs@0x{cand:x}"
                except Exception:
                    pass

        # 2. Check for embedded XZ initramfs
        xpos = 0
        while True:
            xi = dec.find(b"\xfd7zXZ\x00", xpos)
            if xi == -1:
                break
            xpos = xi + 6
            try:
                inner = lzma.LZMADecompressor().decompress(dec[xi:], max_length=max_expanded_bytes)
                if inner.startswith(b"070701") and len(inner) >= 4096:
                    return inner, f"uImage@0x{uoff:x}:xz_initramfs@0x{xi:x}"
            except Exception:
                pass

        # 3. Check for embedded GZIP initramfs
        gpos = 0
        while True:
            gi = dec.find(b"\x1f\x8b\x08", gpos)
            if gi == -1:
                break
            gpos = gi + 3
            try:
                inner = zlib.decompress(dec[gi:], 16 + zlib.MAX_WBITS)[:max_expanded_bytes]
                if inner.startswith(b"070701") and len(inner) >= 4096:
                    return inner, f"uImage@0x{uoff:x}:gzip_initramfs@0x{gi:x}"
            except Exception:
                pass

        # 4. Check for raw uncompressed CPIO initramfs (skip kernel string literal "070701\x00")
        cpos = 0
        while True:
            ci = dec.find(b"070701", cpos)
            if ci == -1 or ci + 110 > len(dec):
                break
            cpos = ci + 6
            hdr_tail = dec[ci + 6 : ci + 110]
            if all(ch in b"0123456789abcdefABCDEF" for ch in hdr_tail):
                return dec[ci:], f"uImage@0x{uoff:x}:raw_cpio_initramfs@0x{ci:x}"

    return None


def _safe_inspect_squashfs_rootfs(sqfs_bytes: bytes) -> dict[str, Any] | None:
    """Safely unpack SquashFS inside the guest using unsquashfs with pure-Python LZMA1 fallback."""
    unsquashfs = shutil.which("unsquashfs")
    with tempfile.TemporaryDirectory(prefix="apate-guest-sqfs-") as tmpdir:
        tmp_path = Path(tmpdir)
        img_file = tmp_path / "rootfs.sqfs"
        out_dir = tmp_path / "extracted"
        img_file.write_bytes(sqfs_bytes)
        err_msg = ""

        if unsquashfs:
            proc = subprocess.run(
                [
                    unsquashfs,
                    "-no-progress",
                    "-no-xattrs",
                    "-ignore-errors",
                    "-no-exit-code",
                    "-d",
                    str(out_dir),
                    str(img_file),
                ],
                capture_output=True,
                timeout=30,
                check=False,
            )
            err_msg = proc.stderr.decode("utf-8", errors="replace").strip()[:300]

        extractor_used = "unsquashfs"
        if not out_dir.exists() or not any(out_dir.iterdir()):
            # Fallback to pure-Python SquashFS v4.0 reader supporting vendor 5-byte LZMA1 headers
            try:
                if out_dir.exists():
                    shutil.rmtree(out_dir)
                SquashFSv4Reader(sqfs_bytes).extract_to(out_dir)
                extractor_used = "apate-sqfs-v4-lzma1"
            except Exception as exc:
                return {
                    "unpacked": False,
                    "error": err_msg or str(exc),
                }

        if not out_dir.exists() or not any(out_dir.iterdir()):
            return {"unpacked": False, "error": err_msg or "empty extraction"}

        tree = _inspect_directory_tree(out_dir)
        tree["unpacked"] = True
        tree["extractor_used"] = extractor_used
        return tree


def _safe_inspect_tar_rootfs(
    raw_bytes: bytes,
    max_expanded_bytes: int = 64 * 1024 * 1024,
    max_files: int = 4096,
) -> dict[str, Any]:
    """Safely inspect an in-memory tar/tar.gz rootfs inside the guest with bomb/symlink guards."""
    result: dict[str, Any] = {
        "is_tar": False,
        "files": [],
        "elf_samples": [],
        "init_candidates": [],
        "web_services": [],
        "kernel_modules": [],
        "nvram_keys": [],
        "radio_blobs": [],
        "symlink_warnings": [],
        "bomb_aborted": False,
    }
    try:
        tf = tarfile.open(fileobj=io.BytesIO(raw_bytes), mode="r:*")
    except (tarfile.TarError, OSError, EOFError):
        return result

    result["is_tar"] = True
    total_read = 0
    nvram_set: set[str] = set()

    with tf:
        for idx, member in enumerate(tf.getmembers()):
            if idx >= max_files:
                result["bomb_aborted"] = True
                break
            norm_name = member.name.lstrip("./")
            if member.issym() or member.islnk():
                if ".." in member.linkname or member.linkname.startswith("/etc/"):
                    result["symlink_warnings"].append(
                        {"name": norm_name, "linkname": member.linkname}
                    )
                continue
            if not member.isfile():
                continue
            if member.size < 0 or total_read + member.size > max_expanded_bytes:
                result["bomb_aborted"] = True
                break

            result["files"].append(norm_name)
            if norm_name in {"sbin/init", "etc/preinit", "etc/init.d/rcS", "bin/busybox"}:
                result["init_candidates"].append(f"/{norm_name}")
            if _SERVICE_RE.search(norm_name):
                result["web_services"].append(f"/{norm_name}")
            if norm_name.endswith(".ko"):
                result["kernel_modules"].append(f"/{norm_name}")
            if _RADIO_FW_RE.search(norm_name):
                result["radio_blobs"].append(f"/{norm_name}")

            extracted = tf.extractfile(member)
            if extracted is None:
                continue
            content = extracted.read(min(member.size, 512 * 1024))
            total_read += len(content)

            if content[:4] == ELF_MAGIC:
                elf = inspect_elf_bytes(content)
                if elf is not None:
                    result["elf_samples"].append(
                        {
                            "path": f"/{norm_name}",
                            "sha256": hashlib.sha256(content).hexdigest(),
                            "elf": elf.to_dict(),
                        }
                    )
            for match in _NVRAM_KEY_RE.findall(content):
                nvram_set.add(match.decode("ascii", errors="ignore"))

    result["nvram_keys"] = sorted(nvram_set)
    return result


def _unwrap_outer_zip(
    raw_firmware: bytes, max_expanded_bytes: int = 96 * 1024 * 1024
) -> tuple[bytes, list[str]]:
    """Safely unwrap up to 2 layers of vendor ZIP / Sercomm-headered ZIP containers inside guest."""
    unwrapped_names: list[str] = []
    cur = raw_firmware
    fw_exts = (".bin", ".chk", ".img", ".trx", ".fw", ".tar", ".tgz", ".gz", ".sqfs", ".squashfs", ".ubi")

    for _depth in range(2):
        # Match ZIP at offset 0 OR embedded right after a short vendor header (e.g. Sercomm @ 0x200)
        pk_off = cur.find(b"PK\x03\x04", 0, 4096)
        if pk_off == -1:
            break
        try:
            zf = zipfile.ZipFile(io.BytesIO(cur[pk_off:]))
        except (zipfile.BadZipFile, OSError):
            break

        candidates: list[zipfile.ZipInfo] = []
        all_files: list[zipfile.ZipInfo] = []
        with zf:
            for info in zf.infolist():
                if info.is_dir() or info.file_size <= 1024 or info.file_size > max_expanded_bytes:
                    continue
                if ".." in Path(info.filename).parts:
                    continue
                all_files.append(info)
                if info.filename.lower().endswith(fw_exts):
                    candidates.append(info)
            pool = candidates or all_files
            if not pool:
                break
            pool.sort(key=lambda i: i.file_size, reverse=True)
            chosen = pool[0]
            try:
                with zf.open(chosen, "r") as fh:
                    payload = fh.read(max_expanded_bytes + 1)
            except (RuntimeError, zipfile.BadZipFile, OSError):
                break
            if len(payload) > max_expanded_bytes:
                break
            tag = f"{chosen.filename} (offset +0x{pk_off:x})" if pk_off else chosen.filename
            unwrapped_names.append(tag)
            cur = payload
    return cur, unwrapped_names


def run_guest_analysis_to_frames(
    raw_firmware: bytes,
    package_id: str,
    worker_image_digest: str = "local-guest-analysis-v1",
    max_expanded_bytes: int = 64 * 1024 * 1024,
    decryptor_plugins: list[Path] | None = None,
) -> bytes:
    """Execute guest-side extraction & decomposition and serialize into Artifact Broker frames."""
    notes: list[str] = []
    # Optional user-supplied vendor decryptor plugins (kept strictly outside Apache-2.0 core)
    dec_registry = VendorDecryptorRegistry()
    for ppath in decryptor_plugins or []:
        dec_registry.load_file(ppath)
    dec_bytes, dec_name = dec_registry.try_decrypt(raw_firmware)
    if dec_name:
        notes.append(
            f"Decrypted via user plugin '{dec_name}' ({len(raw_firmware):,} -> {len(dec_bytes):,} bytes)"
        )
        raw_firmware = dec_bytes

    unwrapped_bytes, zip_members = _unwrap_outer_zip(raw_firmware)
    if zip_members:
        notes.append(
            f"Unwrapped vendor ZIP chain [{' -> '.join(zip_members)}] ({len(unwrapped_bytes):,} bytes)"
        )
        raw_firmware = unwrapped_bytes

    entropy = analyze_entropy_blocks(raw_firmware)
    components: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    evidence: list[dict[str, Any]] = []
    blob_payloads: list[tuple[str, bytes]] = []
    blocked_reason: str | None = None

    detectors = {
        "det-apate-entropy-1.0": {
            "detector_id": "det-apate-entropy-1.0",
            "tool_name": "apate-entropy",
            "tool_version": "1.0.0",
            "worker_image_digest": worker_image_digest,
            "parser_library": "apate.entropy.stdlib",
            "signature_db_id": "none",
        },
        "det-apate-carver-1.0": {
            "detector_id": "det-apate-carver-1.0",
            "tool_name": "apate-magic-carver",
            "tool_version": "1.0.0",
            "worker_image_digest": worker_image_digest,
            "parser_library": "apate.carver.v1",
            "signature_db_id": "apate-sigdb-v1",
        },
        "det-apate-elf-1.0": {
            "detector_id": "det-apate-elf-1.0",
            "tool_name": "apate-elf-inspector",
            "tool_version": "1.0.0",
            "worker_image_digest": worker_image_digest,
            "parser_library": "apate.elf.struct",
            "signature_db_id": "none",
        },
        "det-uimage-parser-1.0": {
            "detector_id": "det-uimage-parser-1.0",
            "tool_name": "apate-uimage-parser",
            "tool_version": "1.0.0",
            "worker_image_digest": worker_image_digest,
            "parser_library": "apate.uimage.struct",
            "signature_db_id": "none",
        },
        "det-sqfs-unsquashfs-1.0": {
            "detector_id": "det-sqfs-unsquashfs-1.0",
            "tool_name": "unsquashfs",
            "tool_version": "system",
            "worker_image_digest": worker_image_digest,
            "parser_library": "squashfs-tools",
            "signature_db_id": "none",
        },
    }

    # 0. Vendor container header detection (TP-Link v1)
    tplink = _parse_tplink_v1_header(raw_firmware)
    if tplink:
        notes.append(
            f"Detected TP-Link v1 header: version={tplink['firmware_version'] or tplink['header_version']} "
            f"hw_id={tplink['hw_id']} kernel@{tplink['kernel_offset']} ({tplink['kernel_len']}B) "
            f"rootfs@{tplink['rootfs_offset']} ({tplink['rootfs_len']}B)"
        )

    # 1. Detect ALL embedded U-Boot uImage headers (bootloaders & Linux kernels)
    uimages = _find_all_uimages(raw_firmware)
    kernel_comp_id: str | None = None
    uboot_comp_id: str | None = None
    boot_idx = 0
    kern_idx = 0

    for uinfo in uimages:
        is_kernel = uinfo["img_type"] == 2 or "linux" in uinfo["name"].lower()
        if is_kernel:
            kern_idx += 1
            comp_id = f"comp-kernel-{kern_idx:02d}"
            role = "OS_KERNEL"
            if kernel_comp_id is None:
                kernel_comp_id = comp_id
        else:
            boot_idx += 1
            comp_id = f"comp-uboot-{boot_idx:02d}"
            role = "BOOTLOADER"
            if uboot_comp_id is None:
                uboot_comp_id = comp_id

        u_off = uinfo["offset"]
        end_pos = min(len(raw_firmware), u_off + 64 + uinfo["size"])
        slice_bytes = raw_firmware[u_off:end_pos]
        slice_sha = hashlib.sha256(slice_bytes).hexdigest()
        blob_payloads.append((slice_sha, slice_bytes))

        kernel_banner: str | None = None
        if is_kernel and len(slice_bytes) > 64:
            payload = slice_bytes[64:]
            for fmt in (lzma.FORMAT_ALONE, lzma.FORMAT_AUTO):
                try:
                    dec = lzma.LZMADecompressor(format=fmt).decompress(payload)
                    lp = dec.find(b"Linux version ")
                    if lp != -1:
                        kernel_banner = (
                            dec[lp : lp + 140].split(b"\x00", 1)[0].decode("ascii", errors="replace")
                        )
                        break
                except lzma.LZMAError:
                    continue

        comp_meta: dict[str, Any] = {
            "uimage_name": uinfo["name"],
            "uimage_type": uinfo["img_type_name"],
            "entry_point": uinfo["entry_point"],
        }
        if kernel_banner:
            comp_meta["linux_banner"] = kernel_banner

        components.append(
            {
                "component_id": comp_id,
                "package_id": package_id,
                "role": role,
                "origin_span": f"0x{u_off:x}..0x{end_pos:x}",
                "target_isa": uinfo["arch"],
                "load_address": uinfo["load_address"],
                "extracted_blob_ref": slice_sha,
                "metadata": comp_meta,
            }
        )
        evidence.append(
            {
                "evidence_id": f"ev-{comp_id}-hdr",
                "component_id": comp_id,
                "claim_key": "target_isa",
                "claim_value": uinfo["arch"],
                "claim_scope": "DECLARED_EXECUTABLE_FORMAT",
                "observation_modality": "STATIC_STRUCTURAL_DECLARATION",
                "origin_artifact": f"raw_image@0x{u_off:x}..0x{u_off + 64:x}",
                "detector_id": "det-uimage-parser-1.0",
                "artifact_lineage": [],
                "claim_derivation_parents": [],
                "notes": f"uImage {uinfo['img_type_name']} header ({uinfo['name']})",
            }
        )

    # 2. Detect SquashFS v4.0 filesystem (either inside a NAND UBI volume or raw flash)
    sq_source_bytes: bytes | None = None
    sq_origin_span = ""
    sq_magic_tag = "hsqs"
    sq_sb: dict[str, Any] | None = None

    # 2a. Check if raw_firmware is a nested tar/tgz wrapper containing a SquashFS/uImage member
    # (e.g. OpenIPC .tgz releases and OpenWrt sysupgrade tarballs: sysupgrade-*/root + kernel)
    nested_tar_unwrapped = False
    try:
        with tarfile.open(fileobj=io.BytesIO(raw_firmware), mode="r:*") as _outer_tf:
            members = _outer_tf.getmembers()
            if 0 < len(members) <= 16:
                for m in members:
                    if not m.isfile() or m.size <= 96 or m.size > max_expanded_bytes:
                        continue
                    fh = _outer_tf.extractfile(m)
                    if fh is None:
                        continue
                    mbytes = fh.read()
                    # Check both direct SquashFS member AND embedded SquashFS inside a nested flash .bin
                    if sq_source_bytes is None:
                        for magic_b, end_c, mtag in (
                            (SQUASHFS_LE_MAGIC, "<", "hsqs"),
                            (SQUASHFS_BE_MAGIC, ">", "sqsh"),
                        ):
                            mp = mbytes.find(magic_b)
                            if mp != -1:
                                sb_cand = _parse_squashfs_superblock(mbytes, mp, end_c)
                                if sb_cand:
                                    sq_source_bytes = mbytes[mp : min(len(mbytes), mp + sb_cand["bytes_used"])]
                                    sq_origin_span = f"tar:{m.name}@0x{mp:x}..0x{mp + len(sq_source_bytes):x}"
                                    sq_magic_tag = mtag
                                    sq_sb = sb_cand
                                    nested_tar_unwrapped = True
                                    notes.append(
                                        f"Unwrapped nested SquashFS from tar member '{m.name}' (+0x{mp:x})"
                                    )
                                    break
                    if mbytes[:4] == UIMAGE_MAGIC and kernel_comp_id is None:
                        uinfo = _parse_uimage_header(mbytes, 0)
                        if uinfo:
                            kernel_comp_id = "comp-kernel-01"
                            k_sha = hashlib.sha256(mbytes).hexdigest()
                            blob_payloads.append((k_sha, mbytes))
                            components.append(
                                {
                                    "component_id": kernel_comp_id,
                                    "package_id": package_id,
                                    "role": "OS_KERNEL",
                                    "origin_span": f"tar:{m.name}@0x0..0x{len(mbytes):x}",
                                    "target_isa": uinfo["arch"],
                                    "load_address": uinfo["load_address"],
                                    "extracted_blob_ref": k_sha,
                                    "metadata": {"uimage_name": uinfo["name"], "nested_member": m.name},
                                }
                            )
                            evidence.append(
                                {
                                    "evidence_id": "ev-nested-kernel-hdr",
                                    "component_id": kernel_comp_id,
                                    "claim_key": "target_isa",
                                    "claim_value": uinfo["arch"],
                                    "claim_scope": "DECLARED_EXECUTABLE_FORMAT",
                                    "observation_modality": "STATIC_STRUCTURAL_DECLARATION",
                                    "origin_artifact": f"tar:{m.name}@0x0..0x40",
                                    "detector_id": "det-uimage-parser-1.0",
                                }
                            )
    except (tarfile.TarError, OSError, EOFError):
        pass

    # 2b. Check NAND UBI volumes FIRST so PEB-fragmented SquashFS isn't carved raw across UBI headers
    ubi_pos = raw_firmware.find(UBI_EC_MAGIC) if sq_source_bytes is None else -1
    ubi_ubifs_vol: tuple[int, bytes] | None = None
    if ubi_pos != -1:
        volumes = extract_ubi_volumes(raw_firmware, start_offset=ubi_pos)
        for vol_id, vol_bytes in sorted(volumes.items()):
            for magic_b, end_c, mtag in ((SQUASHFS_LE_MAGIC, "<", "hsqs"), (SQUASHFS_BE_MAGIC, ">", "sqsh")):
                vp = vol_bytes.find(magic_b)
                if vp != -1:
                    sb_cand = _parse_squashfs_superblock(vol_bytes, vp, end_c)
                    if sb_cand:
                        sq_len = sb_cand["bytes_used"]
                        sq_source_bytes = vol_bytes[vp : min(len(vol_bytes), vp + sq_len)]
                        sq_origin_span = f"ubi_vol{vol_id}@0x{ubi_pos:x}+0x{vp:x}"
                        sq_magic_tag = mtag
                        sq_sb = sb_cand
                        notes.append(
                            f"Reassembled NAND UBI volume {vol_id} at 0x{ubi_pos:x} "
                            f"({len(vol_bytes):,} B -> SquashFS {sq_sb['compression']} {sq_sb['inodes']} inodes)"
                        )
                        break
            if sq_source_bytes is not None:
                break
            if ubi_ubifs_vol is None and vol_bytes[:4] == b"\x31\x18\x10\x06":
                ubi_ubifs_vol = (vol_id, vol_bytes)

        if sq_source_bytes is None and ubi_ubifs_vol is not None:
            vol_id, vol_bytes = ubi_ubifs_vol
            ubifs_sha = hashlib.sha256(vol_bytes).hexdigest()
            blob_payloads.append((ubifs_sha, vol_bytes))
            rootfs_comp_id = "comp-rootfs-ubifs-01"
            primary_isa = "UNKNOWN"
            primary_abi = None
            primary_endian = "le"
            primary_bits = None
            meta_ubi: dict[str, Any] = {
                "ubi_volume_id": vol_id,
                "volume_size_bytes": len(vol_bytes),
            }
            with tempfile.TemporaryDirectory(prefix="apate-guest-ubifs-") as td:
                udir = Path(td) / "extracted"
                ustats = extract_ubifs_to_dir(vol_bytes, udir)
                if udir.exists() and any(udir.iterdir()):
                    tree = _inspect_directory_tree(udir)
                    if tree["elf_samples"]:
                        fe = tree["elf_samples"][0]["elf"]
                        primary_isa = fe["isa"]
                        primary_abi = fe["abi"]
                        primary_endian = fe["endianness"]
                        primary_bits = fe["bitness"]
                    meta_ubi.update(
                        {
                            "unpacked_in_guest": True,
                            "extractor_used": "apate-ubifs-py",
                            "ubifs_nodes_parsed": ustats["nodes_parsed"],
                            "file_count": len(tree["files"]),
                            "init_candidates": tree["init_candidates"],
                            "web_services": tree["web_services"],
                            "kernel_modules_count": len(tree["kernel_modules"]),
                            "kernel_modules_sample": tree["kernel_modules"][:10],
                            "config_files": tree["config_files"],
                            "nvram_keys": tree["nvram_keys"],
                            "symlink_warnings": tree["symlink_warnings"],
                        }
                    )
                    for idx, sample in enumerate(tree["elf_samples"][:5]):
                        elf = sample["elf"]
                        evidence.append(
                            {
                                "evidence_id": f"ev-ubifs-elf-{idx + 1:02d}",
                                "component_id": rootfs_comp_id,
                                "claim_key": "target_isa",
                                "claim_value": elf["isa"],
                                "claim_scope": "DECLARED_EXECUTABLE_FORMAT",
                                "observation_modality": "STATIC_STRUCTURAL_DECLARATION",
                                "origin_artifact": f"{rootfs_comp_id}:{sample['path']}@{elf['header_span']}",
                                "detector_id": "det-apate-elf-1.0",
                                "artifact_lineage": ["extract:apate-ubifs-py"],
                                "claim_derivation_parents": [],
                                "notes": f"ELF {elf['elf_type']} interp={elf['interpreter']}",
                            }
                        )
                    notes.append(
                        f"Reassembled & unpacked NAND UBI volume {vol_id} at 0x{ubi_pos:x} "
                        f"({len(vol_bytes):,} B -> UBIFS {len(tree['files'])} files)"
                    )
                else:
                    meta_ubi["unpacked_in_guest"] = False
                    meta_ubi["unpack_error"] = "UBIFS volume contained no extractable files"
            components.append(
                {
                    "component_id": rootfs_comp_id,
                    "package_id": package_id,
                    "role": "LINUX_USERSPACE",
                    "origin_span": f"ubi_vol{vol_id}@0x{ubi_pos:x}",
                    "target_isa": primary_isa,
                    "abi": primary_abi,
                    "endianness": primary_endian,
                    "bitness": primary_bits,
                    "filesystem_type": "ubifs",
                    "extracted_blob_ref": ubifs_sha,
                    "metadata": meta_ubi,
                }
            )
            evidence.append(
                {
                    "evidence_id": "ev-ubifs-magic-01",
                    "component_id": rootfs_comp_id,
                    "claim_key": "filesystem_type",
                    "claim_value": "ubifs",
                    "claim_scope": "DECLARED_EXECUTABLE_FORMAT",
                    "observation_modality": "STATIC_STRUCTURAL_DECLARATION",
                    "origin_artifact": f"ubi_vol{vol_id}@0x{ubi_pos:x}",
                    "detector_id": "det-apate-carver-1.0",
                    "artifact_lineage": [],
                    "claim_derivation_parents": [],
                }
            )

    # 2b. Direct NOR flash SquashFS carving
    if sq_source_bytes is None:
        sq_le = raw_firmware.find(SQUASHFS_LE_MAGIC)
        sq_be = raw_firmware.find(SQUASHFS_BE_MAGIC)
        sq_pos = min(p for p in (sq_le, sq_be) if p != -1) if (sq_le != -1 or sq_be != -1) else -1
        if sq_pos != -1:
            sq_endian_char = "<" if sq_pos == sq_le else ">"
            sq_magic_tag = "hsqs" if sq_pos == sq_le else "sqsh"
            sq_sb = _parse_squashfs_superblock(raw_firmware, sq_pos, sq_endian_char)
            sq_len = sq_sb["bytes_used"] if sq_sb else (len(raw_firmware) - sq_pos)
            sq_end = min(len(raw_firmware), sq_pos + sq_len)
            sq_source_bytes = raw_firmware[sq_pos:sq_end]
            sq_origin_span = f"0x{sq_pos:x}..0x{sq_end:x}"

    if sq_source_bytes is not None:
        sq_bytes = sq_source_bytes
        sq_sha = hashlib.sha256(sq_bytes).hexdigest()
        blob_payloads.append((sq_sha, sq_bytes))

        rootfs_comp_id = "comp-rootfs-sqfs-01"
        unpacked = _safe_inspect_squashfs_rootfs(sq_bytes)

        primary_isa = "UNKNOWN"
        primary_abi = None
        primary_endian = "le" if sq_magic_tag == "hsqs" else "be"
        primary_bits = None
        meta: dict[str, Any] = {
            "carved_magic": sq_magic_tag,
            "superblock": sq_sb or {},
        }

        if unpacked and unpacked.get("unpacked"):
            if unpacked["elf_samples"]:
                first_elf = unpacked["elf_samples"][0]["elf"]
                primary_isa = first_elf["isa"]
                primary_abi = first_elf["abi"]
                primary_endian = first_elf["endianness"]
                primary_bits = first_elf["bitness"]
            meta.update(
                {
                    "unpacked_in_guest": True,
                    "file_count": len(unpacked["files"]),
                    "init_candidates": unpacked["init_candidates"],
                    "web_services": unpacked["web_services"],
                    "kernel_modules_count": len(unpacked["kernel_modules"]),
                    "kernel_modules_sample": unpacked["kernel_modules"][:10],
                    "config_files": unpacked["config_files"],
                    "nvram_keys": unpacked["nvram_keys"],
                    "symlink_warnings": unpacked["symlink_warnings"],
                }
            )
            for idx, sample in enumerate(unpacked["elf_samples"][:5]):
                elf = sample["elf"]
                evidence.append(
                    {
                        "evidence_id": f"ev-sqfs-elf-{idx + 1:02d}",
                        "component_id": rootfs_comp_id,
                        "claim_key": "target_isa",
                        "claim_value": elf["isa"],
                        "claim_scope": "DECLARED_EXECUTABLE_FORMAT",
                        "observation_modality": "STATIC_STRUCTURAL_DECLARATION",
                        "origin_artifact": f"{rootfs_comp_id}:{sample['path']}@{elf['header_span']}",
                        "detector_id": "det-apate-elf-1.0",
                        "artifact_lineage": ["extract:unsquashfs"],
                        "claim_derivation_parents": [],
                        "notes": f"ELF {elf['elf_type']} interp={elf['interpreter']}",
                    }
                )
            for r_idx, radio_path in enumerate(unpacked["radio_blobs"]):
                r_id = f"comp-wifi-{r_idx + 1:02d}"
                components.append(
                    {
                        "component_id": r_id,
                        "package_id": package_id,
                        "role": "WIRELESS_RADIO_FW",
                        "origin_span": f"{rootfs_comp_id}:{radio_path}",
                        "target_isa": "UNKNOWN",
                        "metadata": {"path": radio_path},
                    }
                )
                ev_id = f"ev-radio-{r_idx + 1:02d}"
                evidence.append(
                    {
                        "evidence_id": ev_id,
                        "component_id": r_id,
                        "claim_key": "component_role",
                        "claim_value": "WIRELESS_RADIO_FW",
                        "claim_scope": "INFERRED_RUNTIME_REQUIREMENT",
                        "observation_modality": "STATIC_HEURISTIC",
                        "origin_artifact": f"{rootfs_comp_id}:{radio_path}",
                        "detector_id": "det-sqfs-unsquashfs-1.0",
                    }
                )
                edges.append(
                    {
                        "edge_id": f"edge-radio-{r_idx + 1:02d}",
                        "source_component_id": rootfs_comp_id,
                        "target_component_id": r_id,
                        "relation": "LOADS_FIRMWARE",
                        "evidence_ids": [ev_id],
                        "interface_path": radio_path,
                    }
                )
        elif unpacked and not unpacked.get("unpacked"):
            meta["unpack_error"] = unpacked.get("error", "unsquashfs failed")

        components.append(
            {
                "component_id": rootfs_comp_id,
                "package_id": package_id,
                "role": "LINUX_USERSPACE",
                "origin_span": sq_origin_span,
                "target_isa": primary_isa,
                "abi": primary_abi,
                "endianness": primary_endian,
                "bitness": primary_bits,
                "filesystem_type": "squashfs",
                "extracted_blob_ref": sq_sha,
                "metadata": meta,
            }
        )
        evidence.append(
            {
                "evidence_id": "ev-sqfs-magic-01",
                "component_id": rootfs_comp_id,
                "claim_key": "filesystem_type",
                "claim_value": "squashfs",
                "claim_scope": "DECLARED_EXECUTABLE_FORMAT",
                "observation_modality": "STATIC_STRUCTURAL_DECLARATION",
                "origin_artifact": f"raw_image@{sq_origin_span}",
                "detector_id": "det-apate-carver-1.0",
                "artifact_lineage": [],
                "claim_derivation_parents": [],
            }
        )
        if kernel_comp_id:
            edge_ev = "ev-kernel-mounts-sqfs"
            evidence.append(
                {
                    "evidence_id": edge_ev,
                    "component_id": kernel_comp_id,
                    "claim_key": "mounts_rootfs",
                    "claim_value": rootfs_comp_id,
                    "claim_scope": "INFERRED_RUNTIME_REQUIREMENT",
                    "observation_modality": "STATIC_HEURISTIC",
                    "origin_artifact": "package_layout",
                    "detector_id": "det-apate-carver-1.0",
                }
            )
            edges.append(
                {
                    "edge_id": "edge-kernel-sqfs",
                    "source_component_id": kernel_comp_id,
                    "target_component_id": rootfs_comp_id,
                    "relation": "MOUNTS",
                    "evidence_ids": [edge_ev],
                }
            )

    # 2d. JFFS2 / CPIO / ext2 / FIT detection when neither SquashFS nor UBIFS found
    has_rootfs = any(c["role"] == "LINUX_USERSPACE" for c in components)
    if not has_rootfs:
        jffs2_hit = find_jffs2_start(raw_firmware)
        if jffs2_hit is not None:
            j_pos, j_end = jffs2_hit
            j_bytes = raw_firmware[j_pos:]
            j_sha = hashlib.sha256(j_bytes).hexdigest()
            blob_payloads.append((j_sha, j_bytes))
            rootfs_comp_id = "comp-rootfs-jffs2-01"
            primary_isa = "UNKNOWN"
            primary_abi = None
            primary_endian = "le" if j_end == "<" else "be"
            primary_bits = None
            meta_j: dict[str, Any] = {"jffs2_offset": hex(j_pos), "jffs2_endian": primary_endian}
            with tempfile.TemporaryDirectory(prefix="apate-guest-jffs2-") as td:
                jdir = Path(td) / "extracted"
                jstats = extract_jffs2_to_dir(j_bytes, jdir, endian=j_end)
                if jdir.exists() and any(jdir.iterdir()):
                    tree = _inspect_directory_tree(jdir)
                    if tree["elf_samples"]:
                        fe = tree["elf_samples"][0]["elf"]
                        primary_isa = fe["isa"]
                        primary_abi = fe["abi"]
                        primary_endian = fe["endianness"]
                        primary_bits = fe["bitness"]
                    meta_j.update(
                        {
                            "unpacked_in_guest": True,
                            "extractor_used": "apate-jffs2-py",
                            "jffs2_nodes_parsed": jstats["nodes_parsed"],
                            "file_count": len(tree["files"]),
                            "init_candidates": tree["init_candidates"],
                            "web_services": tree["web_services"],
                            "kernel_modules_count": len(tree["kernel_modules"]),
                            "kernel_modules_sample": tree["kernel_modules"][:10],
                            "config_files": tree["config_files"],
                            "nvram_keys": tree["nvram_keys"],
                            "symlink_warnings": tree["symlink_warnings"],
                        }
                    )
                    for idx, sample in enumerate(tree["elf_samples"][:5]):
                        elf = sample["elf"]
                        evidence.append(
                            {
                                "evidence_id": f"ev-jffs2-elf-{idx + 1:02d}",
                                "component_id": rootfs_comp_id,
                                "claim_key": "target_isa",
                                "claim_value": elf["isa"],
                                "claim_scope": "DECLARED_EXECUTABLE_FORMAT",
                                "observation_modality": "STATIC_STRUCTURAL_DECLARATION",
                                "origin_artifact": f"{rootfs_comp_id}:{sample['path']}@{elf['header_span']}",
                                "detector_id": "det-apate-elf-1.0",
                                "artifact_lineage": ["extract:apate-jffs2-py"],
                                "claim_derivation_parents": [],
                                "notes": f"ELF {elf['elf_type']} interp={elf['interpreter']}",
                            }
                        )
                    notes.append(
                        f"Unpacked JFFS2 rootfs at 0x{j_pos:x} ({jstats['nodes_parsed']} nodes -> {len(tree['files'])} files)"
                    )
                else:
                    meta_j["unpacked_in_guest"] = False
            components.append(
                {
                    "component_id": rootfs_comp_id,
                    "package_id": package_id,
                    "role": "LINUX_USERSPACE",
                    "origin_span": f"0x{j_pos:x}..0x{len(raw_firmware):x}",
                    "target_isa": primary_isa,
                    "abi": primary_abi,
                    "endianness": primary_endian,
                    "bitness": primary_bits,
                    "filesystem_type": "jffs2",
                    "extracted_blob_ref": j_sha,
                    "metadata": meta_j,
                }
            )
            evidence.append(
                {
                    "evidence_id": "ev-jffs2-magic-01",
                    "component_id": rootfs_comp_id,
                    "claim_key": "filesystem_type",
                    "claim_value": "jffs2",
                    "claim_scope": "DECLARED_EXECUTABLE_FORMAT",
                    "observation_modality": "STATIC_STRUCTURAL_DECLARATION",
                    "origin_artifact": f"raw_image@0x{j_pos:x}",
                    "detector_id": "det-apate-carver-1.0",
                }
            )
            has_rootfs = True

    if not has_rootfs:
        cpio_pos = raw_firmware.find(b"070701")
        cpio_span = ""
        c_bytes: bytes | None = None
        if cpio_pos != -1 and cpio_pos < 65536:
            c_bytes = raw_firmware[cpio_pos:]
            cpio_span = f"0x{cpio_pos:x}..0x{len(raw_firmware):x}"
        else:
            emb = _extract_embedded_initramfs_from_uimages(
                raw_firmware, max_expanded_bytes=max_expanded_bytes
            )
            if emb is not None:
                c_bytes, cpio_span = emb

        if c_bytes is not None:
            c_sha = hashlib.sha256(c_bytes).hexdigest()
            blob_payloads.append((c_sha, c_bytes))
            with tempfile.TemporaryDirectory(prefix="apate-guest-cpio-") as td:
                cdir = Path(td) / "extracted"
                extract_cpio_newc_to_dir(c_bytes, cdir)
                if cdir.exists() and any(cdir.iterdir()):
                    tree = _inspect_directory_tree(cdir)
                    fe = tree["elf_samples"][0]["elf"] if tree["elf_samples"] else None
                    rootfs_comp_id = "comp-rootfs-cpio-01"
                    components.append(
                        {
                            "component_id": rootfs_comp_id,
                            "package_id": package_id,
                            "role": "LINUX_USERSPACE",
                            "origin_span": cpio_span,
                            "target_isa": fe["isa"] if fe else "UNKNOWN",
                            "abi": fe["abi"] if fe else None,
                            "endianness": fe["endianness"] if fe else None,
                            "bitness": fe["bitness"] if fe else None,
                            "filesystem_type": "cpio",
                            "extracted_blob_ref": c_sha,
                            "metadata": {
                                "unpacked_in_guest": True,
                                "extractor_used": "apate-cpio-initramfs-py",
                                "file_count": len(tree["files"]),
                                "init_candidates": tree["init_candidates"],
                                "web_services": tree["web_services"],
                                "kernel_modules_count": len(tree["kernel_modules"]),
                            },
                        }
                    )
                    for idx, sample in enumerate(tree["elf_samples"][:5]):
                        elf = sample["elf"]
                        evidence.append(
                            {
                                "evidence_id": f"ev-cpio-elf-{idx + 1:02d}",
                                "component_id": rootfs_comp_id,
                                "claim_key": "target_isa",
                                "claim_value": elf["isa"],
                                "claim_scope": "DECLARED_EXECUTABLE_FORMAT",
                                "observation_modality": "STATIC_STRUCTURAL_DECLARATION",
                                "origin_artifact": f"{rootfs_comp_id}:{sample['path']}@{elf['header_span']}",
                                "detector_id": "det-apate-elf-1.0",
                                "artifact_lineage": ["extract:cpio_initramfs"],
                                "claim_derivation_parents": [],
                            }
                        )
                    has_rootfs = True

    if not has_rootfs:
        ext2_info = detect_ext2_superblock(raw_firmware)
        if ext2_info is not None:
            notes.append(
                f"Detected ext2/ext4 filesystem superblock (inodes={ext2_info['inodes']}, "
                f"blk_size={ext2_info['block_size']}, vol={ext2_info['volume_name']!r})"
            )
        fit_info = detect_fit_image(raw_firmware)
        if fit_info is not None:
            notes.append(
                f"Detected U-Boot FIT (.itb) Flattened Image Tree at 0x{fit_info['offset']:x} "
                f"({fit_info['totalsize']:,} bytes)"
            )

    # 3. Inspect tar/tar.gz rootfs bundle (only if not already unwrapped as a nested SquashFS container)
    tar_info = (
        {"is_tar": False}
        if nested_tar_unwrapped
        else _safe_inspect_tar_rootfs(raw_firmware, max_expanded_bytes=max_expanded_bytes)
    )
    if tar_info["is_tar"]:
        rootfs_sha = hashlib.sha256(raw_firmware).hexdigest()
        blob_payloads.append((rootfs_sha, raw_firmware))
        rootfs_comp_id = "comp-rootfs-01"

        primary_isa = "UNKNOWN"
        primary_abi = None
        primary_endian = None
        primary_bits = None
        if tar_info["elf_samples"]:
            first_elf = tar_info["elf_samples"][0]["elf"]
            primary_isa = first_elf["isa"]
            primary_abi = first_elf["abi"]
            primary_endian = first_elf["endianness"]
            primary_bits = first_elf["bitness"]

        components.append(
            {
                "component_id": rootfs_comp_id,
                "package_id": package_id,
                "role": "LINUX_USERSPACE",
                "origin_span": f"0x0..0x{len(raw_firmware):x}",
                "target_isa": primary_isa,
                "abi": primary_abi,
                "endianness": primary_endian,
                "bitness": primary_bits,
                "filesystem_type": "tar_rootfs",
                "extracted_blob_ref": rootfs_sha,
                "metadata": {
                    "file_count": len(tar_info["files"]),
                    "init_candidates": tar_info["init_candidates"],
                    "web_services": tar_info["web_services"],
                    "nvram_keys": tar_info["nvram_keys"],
                    "symlink_warnings": tar_info["symlink_warnings"],
                    "bomb_aborted": tar_info["bomb_aborted"],
                },
            }
        )

        for idx, sample in enumerate(tar_info["elf_samples"][:5]):
            elf = sample["elf"]
            evidence.append(
                {
                    "evidence_id": f"ev-rootfs-elf-{idx + 1:02d}",
                    "component_id": rootfs_comp_id,
                    "claim_key": "target_isa",
                    "claim_value": elf["isa"],
                    "claim_scope": "DECLARED_EXECUTABLE_FORMAT",
                    "observation_modality": "STATIC_STRUCTURAL_DECLARATION",
                    "origin_artifact": f"{rootfs_comp_id}:{sample['path']}@{elf['header_span']}",
                    "detector_id": "det-apate-elf-1.0",
                    "artifact_lineage": ["extract:tar_rootfs"],
                    "claim_derivation_parents": [],
                }
            )

        for r_idx, radio_path in enumerate(tar_info["radio_blobs"]):
            r_id = f"comp-wifi-{r_idx + 1:02d}"
            components.append(
                {
                    "component_id": r_id,
                    "package_id": package_id,
                    "role": "WIRELESS_RADIO_FW",
                    "origin_span": f"{rootfs_comp_id}:{radio_path}",
                    "target_isa": "UNKNOWN",
                    "metadata": {"path": radio_path},
                }
            )
            ev_id = f"ev-radio-{r_idx + 1:02d}"
            evidence.append(
                {
                    "evidence_id": ev_id,
                    "component_id": r_id,
                    "claim_key": "component_role",
                    "claim_value": "WIRELESS_RADIO_FW",
                    "claim_scope": "INFERRED_RUNTIME_REQUIREMENT",
                    "observation_modality": "STATIC_HEURISTIC",
                    "origin_artifact": f"{rootfs_comp_id}:{radio_path}",
                    "detector_id": "det-apate-carver-1.0",
                }
            )
            edges.append(
                {
                    "edge_id": f"edge-radio-{r_idx + 1:02d}",
                    "source_component_id": rootfs_comp_id,
                    "target_component_id": r_id,
                    "relation": "LOADS_FIRMWARE",
                    "evidence_ids": [ev_id],
                    "interface_path": radio_path,
                }
            )

    # 4. Direct standalone ELF binary submission
    elif raw_firmware[:4] == ELF_MAGIC:
        elf = inspect_elf_bytes(raw_firmware)
        if elf is not None:
            blob_sha = hashlib.sha256(raw_firmware).hexdigest()
            blob_payloads.append((blob_sha, raw_firmware))
            components.append(
                {
                    "component_id": "comp-service-01",
                    "package_id": package_id,
                    "role": "SERVICE_BINARY",
                    "origin_span": f"0x0..0x{len(raw_firmware):x}",
                    "target_isa": elf.isa,
                    "abi": elf.abi,
                    "endianness": elf.endianness,
                    "bitness": elf.bitness,
                    "extracted_blob_ref": blob_sha,
                    "metadata": {"interpreter": elf.interpreter, "elf_type": elf.elf_type},
                }
            )
            evidence.append(
                {
                    "evidence_id": "ev-service-elf-01",
                    "component_id": "comp-service-01",
                    "claim_key": "target_isa",
                    "claim_value": elf.isa,
                    "claim_scope": "DECLARED_EXECUTABLE_FORMAT",
                    "observation_modality": "STATIC_STRUCTURAL_DECLARATION",
                    "origin_artifact": f"comp-service-01@{elf.header_span}",
                    "detector_id": "det-apate-elf-1.0",
                }
            )

    # 5. Embedded DTB detection
    dtb_pos = raw_firmware.find(DTB_MAGIC)
    if dtb_pos != -1:
        components.append(
            {
                "component_id": "comp-dtb-01",
                "package_id": package_id,
                "role": "CONFIG_STORE",
                "origin_span": f"0x{dtb_pos:x}..0x{min(len(raw_firmware), dtb_pos + 4096):x}",
                "target_isa": "UNKNOWN",
                "metadata": {"format": "flattened_device_tree"},
            }
        )

    # 6. Check encrypted / unextractable image (P01)
    if not components:
        vendor_enc = None
        if raw_firmware[:12] == b"encrpted_img":
            vendor_enc = "D-Link encrpted_img"
        elif raw_firmware[:4] == b"SHRS":
            vendor_enc = "D-Link SHRS AES-128-CBC"
        elif raw_firmware[:7] == b"sErCoMm":
            vendor_enc = "Sercomm vendor container (encrypted/packed)"

        if vendor_enc or (entropy["overall"] >= 7.85 and entropy["high_entropy_ratio"] >= 0.8):
            blocked_reason = "BLOCKED_ENCRYPTED"
            tag = f" [{vendor_enc}]" if vendor_enc else ""
            notes.append(
                f"High uniform entropy ({entropy['overall']} bits/byte){tag} with zero carved "
                "structures; halted cleanly at Level 1 (BLOCKED_ENCRYPTED)."
            )
        else:
            blocked_reason = "NO_RECOGNIZED_COMPONENTS"
            notes.append(
                "No recognized Linux filesystems, ELFs, or bootloaders detected statically."
            )

    # 7. Link bootloader -> kernel if both discovered (never conflating ISAs)
    if uboot_comp_id and kernel_comp_id:
        ev_id = "ev-uboot-boots-kernel"
        evidence.append(
            {
                "evidence_id": ev_id,
                "component_id": uboot_comp_id,
                "claim_key": "boots_component",
                "claim_value": kernel_comp_id,
                "claim_scope": "INFERRED_RUNTIME_REQUIREMENT",
                "observation_modality": "STATIC_HEURISTIC",
                "origin_artifact": "package_layout",
                "detector_id": "det-apate-carver-1.0",
            }
        )
        edges.append(
            {
                "edge_id": "edge-uboot-kernel",
                "source_component_id": uboot_comp_id,
                "target_component_id": kernel_comp_id,
                "relation": "BOOTS",
                "evidence_ids": [ev_id],
            }
        )

    # Emit framed Artifact Broker stream (opaque blobs + flat metadata JSON + END)
    out = bytearray()
    seen_blobs: set[str] = set()
    for sha, blob in blob_payloads:
        if sha not in seen_blobs:
            out.extend(encode_frame(FRAME_BLOB, blob))
            seen_blobs.add(sha)

    manifest = {
        "package_id": package_id,
        "entropy_summary": entropy,
        "tplink_header": tplink,
        "components": components,
        "component_edges": edges,
        "detectors": detectors,
        "evidence_records": evidence,
        "analysis_notes": notes,
        "blocked_reason": blocked_reason,
    }
    out.extend(
        encode_frame(
            FRAME_METADATA_JSON,
            json.dumps(manifest, sort_keys=True).encode("utf-8"),
        )
    )
    out.extend(encode_frame(FRAME_END, b""))
    return bytes(out)
