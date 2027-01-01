"""Pure-Python Guest Filesystem Unpackers (JFFS2, UBIFS, CPIO, ext2/ext4, FIT) & Decryptor Plugins.

All unpackers enforce strict path-traversal, file-count, and expanded-byte limits inside
the isolated analysis guest without requiring host mounts or external native packages.
"""

from __future__ import annotations

import importlib.util
import io
import lzma
import os
import stat
import struct
import zlib
from pathlib import Path
from typing import Any, Callable

# ---------------------------------------------------------------------------
# Pure-Python LZO1X Decompressor (for UBIFS / JFFS2 LZO-compressed data nodes)
# ---------------------------------------------------------------------------


def decompress_lzo1x(src: bytes, expected_size: int = 0) -> bytes:
    """Decompress raw LZO1X stream (used by Linux kernel JFFS2/UBIFS)."""
    out = bytearray()
    n = len(src)
    ip = 0
    if n == 0:
        return b""

    def _copy_match(m_pos: int, m_len: int) -> None:
        if m_pos < 0 or m_pos >= len(out):
            raise ValueError("Invalid LZO1X back-reference")
        for _ in range(m_len):
            out.append(out[m_pos])
            m_pos += 1

    # Initial literal run
    t = src[ip]
    ip += 1
    if t > 17:
        t -= 17
        out.extend(src[ip : ip + t])
        ip += t
        if ip >= n:
            return bytes(out)
        t = src[ip]
        ip += 1
    else:
        # Enter main loop directly
        if t < 16:
            if t == 0:
                while ip < n and src[ip] == 0:
                    t += 255
                    ip += 1
                if ip < n:
                    t += 15 + src[ip]
                    ip += 1
            lit_len = t + 3
            out.extend(src[ip : ip + lit_len])
            ip += lit_len
            if ip >= n:
                return bytes(out)
            t = src[ip]
            ip += 1
            if t < 16:
                m_pos = len(out) - 1 - 0x0800 - (t >> 2) - (src[ip] << 2)
                ip += 1
                _copy_match(m_pos, 3)
                t = src[ip - 2] & 3
                if t:
                    out.extend(src[ip : ip + t])
                    ip += t
                if ip >= n:
                    return bytes(out)
                t = src[ip]
                ip += 1

    while ip <= n:
        if t >= 64:
            m_pos = len(out) - 1 - ((t >> 2) & 7) - (src[ip] << 3)
            ip += 1
            m_len = (t >> 5) + 1
            _copy_match(m_pos, m_len)
        elif t >= 32:
            t &= 31
            if t == 0:
                while ip < n and src[ip] == 0:
                    t += 255
                    ip += 1
                if ip < n:
                    t += 31 + src[ip]
                    ip += 1
            b0, b1 = src[ip], src[ip + 1]
            ip += 2
            m_pos = len(out) - 1 - ((b0 >> 2) + (b1 << 6))
            _copy_match(m_pos, t + 2)
            t = b0 & 3
            if t:
                out.extend(src[ip : ip + t])
                ip += t
            if ip >= n:
                break
            t = src[ip]
            ip += 1
            continue
        elif t >= 16:
            m_pos = len(out) - ((t & 8) << 11)
            t &= 7
            if t == 0:
                while ip < n and src[ip] == 0:
                    t += 255
                    ip += 1
                if ip < n:
                    t += 7 + src[ip]
                    ip += 1
            b0, b1 = src[ip], src[ip + 1]
            ip += 2
            m_pos -= (b0 >> 2) + (b1 << 6)
            if m_pos == len(out):
                break  # End-of-stream marker
            m_pos -= 0x4000
            _copy_match(m_pos, t + 2)
            t = b0 & 3
            if t:
                out.extend(src[ip : ip + t])
                ip += t
            if ip >= n:
                break
            t = src[ip]
            ip += 1
            continue
        else:
            # Literal run (t < 16)
            if t == 0:
                while ip < n and src[ip] == 0:
                    t += 255
                    ip += 1
                if ip < n:
                    t += 15 + src[ip]
                    ip += 1
            lit_len = t + 3
            out.extend(src[ip : ip + lit_len])
            ip += lit_len
            if ip >= n:
                break
            t = src[ip]
            ip += 1
            if t < 16:
                m_pos = len(out) - 1 - 0x0800 - (t >> 2) - (src[ip] << 2)
                ip += 1
                _copy_match(m_pos, 3)
                t = src[ip - 2] & 3
                if t:
                    out.extend(src[ip : ip + t])
                    ip += t
                if ip >= n:
                    break
                t = src[ip]
                ip += 1
            continue

        # Match done for t >= 64: trailing literals in low 2 bits of previous token
        lit = t & 3
        if lit:
            out.extend(src[ip : ip + lit])
            ip += lit
        if ip >= n:
            break
        t = src[ip]
        ip += 1

    if expected_size and len(out) > expected_size:
        return bytes(out[:expected_size])
    return bytes(out)


# ---------------------------------------------------------------------------
# Pure-Python JFFS2 Unpacker (LE & BE, ZLIB/RTIME/ZERO/NONE/LZO/LZMA)
# ---------------------------------------------------------------------------

JFFS2_MAGIC_LE = b"\x85\x19"
JFFS2_MAGIC_BE = b"\x19\x85"
JFFS2_NODETYPE_DIRENT = 0xE001
JFFS2_NODETYPE_INODE = 0xE002

_JFFS2_COMPR_NONE = 0x00
_JFFS2_COMPR_ZERO = 0x01
_JFFS2_COMPR_RTIME = 0x02
_JFFS2_COMPR_ZLIB = 0x06
_JFFS2_COMPR_LZO = 0x07
_JFFS2_COMPR_LZMA = 0x08


def _jffs2_rtime_decompress(src: bytes, dsize: int) -> bytes:
    out = bytearray(dsize)
    positions = [0] * 256
    outpos = 0
    pos = 0
    slen = len(src)
    while outpos < dsize and pos + 1 < slen:
        value = src[pos]
        pos += 1
        out[outpos] = value
        outpos += 1
        repeat = src[pos]
        pos += 1
        backoffs = positions[value]
        positions[value] = outpos
        if repeat:
            if backoffs + repeat >= outpos:
                while repeat and outpos < dsize:
                    out[outpos] = out[backoffs]
                    outpos += 1
                    backoffs += 1
                    repeat -= 1
            else:
                end = min(dsize, outpos + repeat)
                cnt = end - outpos
                out[outpos:end] = out[backoffs : backoffs + cnt]
                outpos += cnt
    return bytes(out[:outpos])


def find_jffs2_start(data: bytes) -> tuple[int, str] | None:
    """Locate a valid JFFS2 partition start by checking for dense DIRENT/INODE nodes."""
    for sig, endian in (
        (b"\x85\x19\x01\xe0", "<"),
        (b"\x85\x19\x02\xe0", "<"),
        (b"\x19\x85\xe0\x01", ">"),
        (b"\x19\x85\xe0\x02", ">"),
    ):
        pos = 0
        while True:
            idx = data.find(sig, pos)
            if idx == -1 or idx + 44 > len(data):
                break
            _m, ntype, totlen = struct.unpack_from(f"{endian}HHI", data, idx)
            if 40 <= totlen <= 65536 and idx + totlen <= len(data):
                nxt = (idx + totlen + 3) & ~3
                if nxt + 4 <= len(data):
                    nmagic = data[nxt : nxt + 2]
                    if nmagic == (JFFS2_MAGIC_LE if endian == "<" else JFFS2_MAGIC_BE):
                        return idx, endian
            pos = idx + 4
    return None


def _decompress_jffs2_payload(compr: int, raw: bytes, dsize: int) -> bytes:
    if compr == _JFFS2_COMPR_NONE:
        return raw[:dsize] if dsize else raw
    if compr == _JFFS2_COMPR_ZERO:
        return b"\x00" * dsize
    if compr == _JFFS2_COMPR_RTIME:
        return _jffs2_rtime_decompress(raw, dsize)
    if compr == _JFFS2_COMPR_ZLIB:
        return zlib.decompress(raw)
    if compr == _JFFS2_COMPR_LZO:
        return decompress_lzo1x(raw, dsize)
    if compr == _JFFS2_COMPR_LZMA:
        return lzma.decompress(raw)
    raise ValueError(f"Unsupported JFFS2 compression id={compr}")


def extract_jffs2_to_dir(
    data: bytes,
    dest_dir: Path,
    endian: str = "<",
    max_files: int = 8192,
    max_total_bytes: int = 128 * 1024 * 1024,
) -> dict[str, Any]:
    """Extract a JFFS2 image slice into dest_dir safely without native dependencies."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    magic_bytes = JFFS2_MAGIC_LE if endian == "<" else JFFS2_MAGIC_BE
    n = len(data)

    # dirents: (pino, name) -> (version, ino, dtype)
    dirents: dict[tuple[int, str], tuple[int, int, int]] = {}
    # inodes: ino -> {"mode": int, "isize": int, "version": int, "frags": list[(offset, version, bytes)]}
    inodes: dict[int, dict[str, Any]] = {}

    pos = 0
    nodes_parsed = 0
    while pos + 12 <= n:
        idx = data.find(magic_bytes, pos)
        if idx == -1 or idx + 12 > n:
            break
        _m, ntype, totlen, _hcrc = struct.unpack_from(f"{endian}HHII", data, idx)
        if totlen < 12 or idx + totlen > n or totlen > 131072:
            pos = idx + 2
            continue

        if ntype == JFFS2_NODETYPE_DIRENT and totlen >= 40:
            pino, version, ino, _mctime, nsize, dtype = struct.unpack_from(
                f"{endian}IIIIBB", data, idx + 12
            )
            if 40 + nsize <= totlen and nsize > 0:
                raw_name = data[idx + 40 : idx + 40 + nsize]
                name = raw_name.decode("utf-8", errors="replace").strip("\x00")
                if name and "/" not in name and name not in {".", ".."}:
                    key = (pino, name)
                    prev = dirents.get(key)
                    if prev is None or version >= prev[0]:
                        dirents[key] = (version, ino, dtype)
                nodes_parsed += 1
            pos = (idx + totlen + 3) & ~3
            continue

        if ntype == JFFS2_NODETYPE_INODE and totlen >= 68:
            (
                ino,
                version,
                mode,
                _uid,
                _gid,
                isize,
                _atime,
                _mtime,
                _ctime,
                offset,
                csize,
                dsize,
                compr,
                _ucompr,
                _flags,
            ) = struct.unpack_from(f"{endian}IIIHHIIIIIIIBBH", data, idx + 12)
            if 68 + csize <= totlen:
                rec = inodes.get(ino)
                if rec is None:
                    rec = {"mode": mode, "isize": isize, "version": version, "frags": []}
                    inodes[ino] = rec
                elif version >= rec["version"]:
                    rec["mode"] = mode
                    rec["isize"] = isize
                    rec["version"] = version
                if dsize > 0 or csize > 0:
                    payload = data[idx + 68 : idx + 68 + csize]
                    try:
                        dec = _decompress_jffs2_payload(compr, payload, dsize)
                        rec["frags"].append((offset, version, dec))
                    except Exception:
                        pass
                nodes_parsed += 1
            pos = (idx + totlen + 3) & ~3
            continue

        pos = (idx + totlen + 3) & ~3

    # Build parent -> children map from highest-version non-deleted dirents (ino != 0)
    children: dict[int, list[tuple[str, int, int]]] = {}
    for (pino, name), (_ver, ino, dtype) in dirents.items():
        if ino == 0:
            continue
        children.setdefault(pino, []).append((name, ino, dtype))

    extracted_files = 0
    extracted_bytes = 0
    resolved_root = dest_dir.resolve()

    def _assemble_inode_bytes(rec: dict[str, Any]) -> bytes:
        frags = sorted(rec["frags"], key=lambda x: x[1])  # apply oldest version -> newest
        if not frags:
            return b""
        max_end = max([rec["isize"]] + [off + len(chunk) for off, _v, chunk in frags])
        max_end = min(max_end, 32 * 1024 * 1024)
        buf = bytearray(max_end)
        for off, _v, chunk in frags:
            if off < max_end:
                end = min(max_end, off + len(chunk))
                buf[off:end] = chunk[: end - off]
        return bytes(buf[: rec["isize"]] if rec["isize"] <= len(buf) else buf)

    def _walk(pino: int, cur_dir: Path, depth: int = 0) -> None:
        nonlocal extracted_files, extracted_bytes
        if depth > 32 or extracted_files >= max_files or extracted_bytes >= max_total_bytes:
            return
        for name, ino, dtype in sorted(children.get(pino, [])):
            if extracted_files >= max_files or extracted_bytes >= max_total_bytes:
                break
            target = (cur_dir / name).resolve()
            if resolved_root not in target.parents:
                continue
            rec = inodes.get(ino)
            mode = rec["mode"] if rec else 0
            is_dir = dtype == 4 or stat.S_ISDIR(mode)
            is_lnk = dtype == 10 or stat.S_ISLNK(mode)
            is_reg = dtype == 8 or stat.S_ISREG(mode)

            if is_dir:
                target.mkdir(parents=True, exist_ok=True)
                _walk(ino, target, depth + 1)
            elif is_lnk and rec:
                link_target = _assemble_inode_bytes(rec).decode("utf-8", errors="replace").strip("\x00")
                if link_target and not target.exists() and not target.is_symlink():
                    try:
                        target.symlink_to(link_target)
                        extracted_files += 1
                    except OSError:
                        pass
            elif is_reg and rec:
                content = _assemble_inode_bytes(rec)
                if extracted_bytes + len(content) > max_total_bytes:
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.is_symlink():
                    continue
                target.write_bytes(content)
                try:
                    target.chmod((mode & 0o777) or 0o644)
                except OSError:
                    pass
                extracted_files += 1
                extracted_bytes += len(content)

    _walk(1, dest_dir)
    return {
        "nodes_parsed": nodes_parsed,
        "extracted_files": extracted_files,
        "extracted_bytes": extracted_bytes,
    }


# ---------------------------------------------------------------------------
# Pure-Python UBIFS Unpacker (0x06101831, NONE/LZO/ZLIB)
# ---------------------------------------------------------------------------

UBIFS_NODE_MAGIC = b"\x31\x18\x10\x06"
_UBIFS_INO_NODE = 0
_UBIFS_DATA_NODE = 1
_UBIFS_DENT_NODE = 2
_UBIFS_COMPR_NONE = 0
_UBIFS_COMPR_LZO = 1
_UBIFS_COMPR_ZLIB = 2
_UBIFS_BLOCK_SIZE = 4096


def extract_ubifs_to_dir(
    vol_bytes: bytes,
    dest_dir: Path,
    max_files: int = 8192,
    max_total_bytes: int = 128 * 1024 * 1024,
) -> dict[str, Any]:
    """Extract a reassembled UBIFS volume image into dest_dir in pure Python."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    n = len(vol_bytes)

    # inodes: ino -> (sqnum, mode, size, symlink_data)
    inodes: dict[int, tuple[int, int, int, bytes]] = {}
    # dentries: (pino, name) -> (sqnum, ino, dtype)
    dentries: dict[tuple[int, str], tuple[int, int, int]] = {}
    # data_blocks: (ino, block_num) -> (sqnum, bytes)
    data_blocks: dict[tuple[int, int], tuple[int, bytes]] = {}

    off = 0
    nodes_parsed = 0
    while off + 24 <= n:
        idx = vol_bytes.find(UBIFS_NODE_MAGIC, off)
        if idx == -1 or idx + 24 > n:
            break
        _magic, _crc, sqnum, nlen, ntype, _gtype = struct.unpack_from("<IIQIBB", vol_bytes, idx)
        if nlen < 24 or idx + nlen > n or nlen > 262144:
            off = idx + 4
            continue

        if ntype == _UBIFS_INO_NODE and nlen >= 160:
            # struct ubifs_ino_node: ch(24) key(16) creat_sqnum(8) size(8)
            # atime/ctime/mtime sec(24) nsec(12) nlink(4) uid(4) gid(4) mode(4)@104 flags(4) data_len(4)@112
            ino = struct.unpack_from("<I", vol_bytes, idx + 24)[0]
            size = struct.unpack_from("<Q", vol_bytes, idx + 48)[0]
            mode = struct.unpack_from("<I", vol_bytes, idx + 104)[0]
            data_len = struct.unpack_from("<I", vol_bytes, idx + 112)[0]
            sym_data = vol_bytes[idx + 160 : min(idx + nlen, idx + 160 + data_len)]
            prev = inodes.get(ino)
            if prev is None or sqnum >= prev[0]:
                inodes[ino] = (sqnum, mode, int(size), sym_data)
            nodes_parsed += 1
        elif ntype == _UBIFS_DENT_NODE and nlen >= 56:
            # key(16) @24 -> pino = key0
            pino = struct.unpack_from("<I", vol_bytes, idx + 24)[0]
            # inum(8) @40, pad(1) @48, type(1) @49, nlen(2) @50, pad(4) @52, name @56
            inum, _p1, dtype, name_len = struct.unpack_from("<QBBH", vol_bytes, idx + 40)
            if 56 + name_len <= nlen and name_len > 0:
                name = vol_bytes[idx + 56 : idx + 56 + name_len].decode("utf-8", errors="replace").strip("\x00")
                if name and "/" not in name and name not in {".", ".."}:
                    key = (pino, name)
                    prev_d = dentries.get(key)
                    if prev_d is None or sqnum >= prev_d[0]:
                        dentries[key] = (sqnum, int(inum), dtype)
            nodes_parsed += 1
        elif ntype == _UBIFS_DATA_NODE and nlen > 48:
            # key(16) @24 -> key0=ino, key1=(type<<29)|block_num
            ino, key1 = struct.unpack_from("<II", vol_bytes, idx + 24)
            block_num = key1 & 0x1FFFFFFF
            dsize, compr_type = struct.unpack_from("<IH", vol_bytes, idx + 40)
            raw_payload = vol_bytes[idx + 48 : idx + nlen]
            bk = (ino, block_num)
            prev_b = data_blocks.get(bk)
            if prev_b is None or sqnum >= prev_b[0]:
                try:
                    if compr_type == _UBIFS_COMPR_NONE:
                        dec = raw_payload[:dsize] if dsize else raw_payload
                    elif compr_type == _UBIFS_COMPR_ZLIB:
                        try:
                            dec = zlib.decompress(raw_payload, -15)
                        except zlib.error:
                            dec = zlib.decompress(raw_payload)
                    elif compr_type == _UBIFS_COMPR_LZO:
                        dec = decompress_lzo1x(raw_payload, dsize)
                    else:
                        dec = b""
                    if dec:
                        data_blocks[bk] = (sqnum, dec)
                except Exception:
                    pass
            nodes_parsed += 1

        off = idx + ((nlen + 7) & ~7)

    # Index blocks per inode
    blocks_by_ino: dict[int, list[tuple[int, bytes]]] = {}
    for (ino, bnum), (_sq, payload) in data_blocks.items():
        blocks_by_ino.setdefault(ino, []).append((bnum, payload))

    children: dict[int, list[tuple[str, int, int]]] = {}
    for (pino, name), (_sq, inum, dtype) in dentries.items():
        if inum == 0:
            continue
        children.setdefault(pino, []).append((name, inum, dtype))

    extracted_files = 0
    extracted_bytes = 0
    resolved_root = dest_dir.resolve()

    def _walk(pino: int, cur_dir: Path, depth: int = 0) -> None:
        nonlocal extracted_files, extracted_bytes
        if depth > 32 or extracted_files >= max_files or extracted_bytes >= max_total_bytes:
            return
        for name, inum, dtype in sorted(children.get(pino, [])):
            if extracted_files >= max_files or extracted_bytes >= max_total_bytes:
                break
            target = (cur_dir / name).resolve()
            if resolved_root not in target.parents:
                continue
            irec = inodes.get(inum)
            mode = irec[1] if irec else 0
            fsize = irec[2] if irec else 0
            sym_data = irec[3] if irec else b""
            # UBIFS dent types: 0=REG, 1=DIR, 2=LNK
            is_dir = dtype == 1 or stat.S_ISDIR(mode)
            is_lnk = dtype == 2 or stat.S_ISLNK(mode)
            is_reg = dtype == 0 or stat.S_ISREG(mode)

            if is_dir:
                target.mkdir(parents=True, exist_ok=True)
                _walk(inum, target, depth + 1)
            elif is_lnk:
                link_t = sym_data.decode("utf-8", errors="replace").strip("\x00")
                if link_t and not target.exists() and not target.is_symlink():
                    try:
                        target.symlink_to(link_t)
                        extracted_files += 1
                    except OSError:
                        pass
            elif is_reg:
                blks = blocks_by_ino.get(inum, [])
                out_len = min(fsize, 32 * 1024 * 1024)
                if out_len == 0 and blks:
                    out_len = max((bn + 1) * _UBIFS_BLOCK_SIZE for bn, _ in blks)
                if extracted_bytes + out_len > max_total_bytes:
                    continue
                buf = bytearray(out_len)
                for bnum, chunk in blks:
                    start = bnum * _UBIFS_BLOCK_SIZE
                    if start < out_len:
                        end = min(out_len, start + len(chunk))
                        buf[start:end] = chunk[: end - start]
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.is_symlink():
                    continue
                target.write_bytes(bytes(buf))
                try:
                    target.chmod((mode & 0o777) or 0o644)
                except OSError:
                    pass
                extracted_files += 1
                extracted_bytes += len(buf)

    _walk(1, dest_dir)
    return {
        "nodes_parsed": nodes_parsed,
        "extracted_files": extracted_files,
        "extracted_bytes": extracted_bytes,
    }


# ---------------------------------------------------------------------------
# Pure-Python CPIO newc (070701 / 070702) Unpacker
# ---------------------------------------------------------------------------


def extract_cpio_newc_to_dir(
    data: bytes,
    dest_dir: Path,
    max_files: int = 8192,
    max_total_bytes: int = 128 * 1024 * 1024,
) -> dict[str, Any]:
    """Safely unpack SVR4 newc CPIO archive (070701/070702) with traversal/bomb caps."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    resolved_root = dest_dir.resolve()
    pos = 0
    n = len(data)
    extracted_files = 0
    extracted_bytes = 0

    while pos + 110 <= n and extracted_files < max_files and extracted_bytes < max_total_bytes:
        magic = data[pos : pos + 6]
        if magic not in (b"070701", b"070702"):
            break
        try:
            mode = int(data[pos + 14 : pos + 22], 16)
            filesize = int(data[pos + 54 : pos + 62], 16)
            namesize = int(data[pos + 94 : pos + 102], 16)
        except ValueError:
            break
        name_start = pos + 110
        name_end = name_start + namesize
        if name_end > n:
            break
        raw_name = data[name_start:name_end].rstrip(b"\x00").decode("utf-8", errors="replace")
        data_start = (name_end + 3) & ~3
        data_end = data_start + filesize
        if data_end > n:
            break
        pos = (data_end + 3) & ~3

        if raw_name == "TRAILER!!!":
            break
        if ".." in Path(raw_name).parts or raw_name.startswith("/"):
            continue
        rel = raw_name.lstrip("./")
        if not rel or ".." in Path(rel).parts:
            continue
        target = (dest_dir / rel).resolve()
        if resolved_root not in target.parents and target != resolved_root:
            continue

        payload = data[data_start:data_end]
        if stat.S_ISDIR(mode):
            target.mkdir(parents=True, exist_ok=True)
        elif stat.S_ISLNK(mode):
            target.parent.mkdir(parents=True, exist_ok=True)
            link_t = payload.decode("utf-8", errors="replace").strip("\x00")
            if link_t and not target.exists() and not target.is_symlink():
                try:
                    target.symlink_to(link_t)
                    extracted_files += 1
                except OSError:
                    pass
        elif stat.S_ISREG(mode):
            if extracted_bytes + len(payload) > max_total_bytes:
                break
            target.parent.mkdir(parents=True, exist_ok=True)
            if not target.is_symlink():
                target.write_bytes(payload)
                try:
                    target.chmod((mode & 0o777) or 0o644)
                except OSError:
                    pass
                extracted_files += 1
                extracted_bytes += len(payload)

    return {"extracted_files": extracted_files, "extracted_bytes": extracted_bytes}


# ---------------------------------------------------------------------------
# FIT Image (.itb Flattened Device Tree 0xd00dfeed) & ext2/ext4 Detector
# ---------------------------------------------------------------------------


def detect_ext2_superblock(data: bytes) -> dict[str, Any] | None:
    """Detect ext2/ext3/ext4 filesystem superblock (magic 0xEF53 at +0x438)."""
    if len(data) < 0x480:
        return None
    magic = struct.unpack_from("<H", data, 0x438)[0]
    if magic != 0xEF53:
        return None
    inodes_cnt, blocks_cnt = struct.unpack_from("<II", data, 0x400)
    log_blk = struct.unpack_from("<I", data, 0x418)[0]
    vol_name = data[0x478:0x488].split(b"\x00", 1)[0].decode("ascii", errors="replace")
    return {
        "inodes": inodes_cnt,
        "blocks": blocks_cnt,
        "block_size": 1024 << min(log_blk, 6),
        "volume_name": vol_name,
    }


def detect_fit_image(data: bytes) -> dict[str, Any] | None:
    """Detect U-Boot FIT (.itb) Flattened Image Tree header (0xd00dfeed + /images)."""
    pos = data.find(b"\xd0\x0d\xfe\xed", 0, 65536)
    if pos == -1 or pos + 40 > len(data):
        return None
    _magic, totalsize = struct.unpack_from(">II", data, pos)
    if totalsize < 256 or totalsize > len(data) - pos + 4096:
        return None
    window = data[pos : min(len(data), pos + min(totalsize, 262144))]
    if b"images" in window and (b"configurations" in window or b"kernel" in window):
        return {"offset": pos, "totalsize": totalsize}
    return None


# ---------------------------------------------------------------------------
# Pluggable User-Supplied Vendor Decryptor Plugin Registry (Outside Apache Core)
# ---------------------------------------------------------------------------


class VendorDecryptorRegistry:
    """Loads optional user-supplied firmware decryptor plugins from disk.

    Each plugin module defines:
        NAME: str
        def can_decrypt(data: bytes) -> bool
        def decrypt(data: bytes) -> bytes
    """

    def __init__(self, plugin_dirs: list[Path] | None = None) -> None:
        self._plugins: list[tuple[str, Callable[[bytes], bool], Callable[[bytes], bytes]]] = []
        default_dir = Path.home() / ".config" / "apate" / "decryptors"
        for d in plugin_dirs or ([default_dir] if default_dir.is_dir() else []):
            self.load_directory(d)

    def load_file(self, plugin_path: Path) -> str:
        spec = importlib.util.spec_from_file_location(f"apate_dec_{plugin_path.stem}", plugin_path)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"Cannot load decryptor plugin: {plugin_path}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        name = getattr(mod, "NAME", plugin_path.stem)
        can_fn = getattr(mod, "can_decrypt", None)
        dec_fn = getattr(mod, "decrypt", None)
        if not callable(can_fn) or not callable(dec_fn):
            raise RuntimeError(f"Decryptor plugin {plugin_path} must define can_decrypt(bytes) and decrypt(bytes)")
        self._plugins.append((str(name), can_fn, dec_fn))
        return str(name)

    def load_directory(self, directory: Path) -> int:
        loaded = 0
        if not directory.is_dir():
            return 0
        for py in sorted(directory.glob("*.py")):
            if py.name.startswith("_"):
                continue
            try:
                self.load_file(py)
                loaded += 1
            except Exception:
                continue
        return loaded

    def try_decrypt(self, data: bytes) -> tuple[bytes, str | None]:
        for name, can_fn, dec_fn in self._plugins:
            try:
                if can_fn(data):
                    out = dec_fn(data)
                    if isinstance(out, (bytes, bytearray)) and len(out) > 0:
                        return bytes(out), name
            except Exception:
                continue
        return data, None
