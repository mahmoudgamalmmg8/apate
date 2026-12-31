"""Pure-Python SquashFS v4.0 extractor supporting non-standard vendor LZMA1 (5-byte header).

Many TP-Link, OpenWrt, and Atheros/QCA firmware images pack SquashFS v4.0 with 5-byte
LZMA1 headers (omitting the 8-byte uncompressed size field), causing stock Debian
`unsquashfs` to fail with `lzma uncompress failed with error code 9`.

Runs strictly inside the guest analysis agent with hard file-count, byte-size, and
path-traversal guards (never invoked directly on untrusted inputs on the host).
"""

from __future__ import annotations

import lzma
import os
import struct
import zlib
from pathlib import Path

SQFS_MAGIC_LE = b"hsqs"
UNKNOWN_SIZE_LE = struct.pack("<Q", 0xFFFFFFFFFFFFFFFF)


def _decompress_block(raw: bytes, comp_id: int) -> bytes:
    if comp_id == 1:
        return zlib.decompress(raw)
    if comp_id == 4:
        return lzma.decompress(raw)
    if comp_id == 2:
        # Try standard LZMA-ALONE first, then vendor 5-byte LZMA1 header (TP-Link / OpenWrt)
        try:
            return lzma.LZMADecompressor(format=lzma.FORMAT_ALONE).decompress(raw)
        except lzma.LZMAError:
            pass
        if len(raw) > 5:
            patched = raw[:5] + UNKNOWN_SIZE_LE + raw[5:]
            return lzma.LZMADecompressor(format=lzma.FORMAT_ALONE).decompress(patched)
    raise ValueError(f"Unsupported SquashFS compression id={comp_id}")


class SquashFSv4Reader:
    """Minimal safe read-only SquashFS v4.0 (LE) extractor with vendor LZMA1 support."""

    def __init__(self, data: bytes) -> None:
        if len(data) < 96 or data[:4] != SQFS_MAGIC_LE:
            raise ValueError("Not a little-endian SquashFS v4.0 image")
        fields = struct.unpack_from("<4sIIIIHHHHHHQQQQQQQQ", data, 0)
        (
            _magic,
            self.inode_count,
            self.mkfs_time,
            self.block_size,
            self.fragment_count,
            self.comp_id,
            _block_log,
            self.flags,
            _no_ids,
            maj,
            minr,
            self.root_inode_ref,
            self.bytes_used,
            self.id_table,
            self.xattr_table,
            self.inode_table,
            self.dir_table,
            self.frag_table,
            self.export_table,
        ) = fields
        if maj != 4 or minr != 0:
            raise ValueError(f"Unsupported SquashFS version {maj}.{minr}")
        self.data = data
        self._meta_cache: dict[tuple[int, int], tuple[bytes, int]] = {}
        self._frag_cache: dict[int, bytes] = {}
        self._frag_entries = self._load_fragment_table()

    def _read_meta_block(self, table_start: int, block_offset: int) -> tuple[bytes, int]:
        key = (table_start, block_offset)
        if key in self._meta_cache:
            return self._meta_cache[key]
        pos = table_start + block_offset
        hdr = struct.unpack_from("<H", self.data, pos)[0]
        size = hdr & 0x7FFF
        uncomp = bool(hdr & 0x8000)
        raw = self.data[pos + 2 : pos + 2 + size]
        out = raw if uncomp else _decompress_block(raw, self.comp_id)
        next_block_offset = block_offset + 2 + size
        self._meta_cache[key] = (out, next_block_offset)
        return out, next_block_offset

    def _read_meta_bytes(
        self, table_start: int, block_offset: int, inner_offset: int, length: int
    ) -> tuple[bytes, int, int]:
        buf = bytearray()
        cur_blk = block_offset
        cur_off = inner_offset
        while len(buf) < length:
            blk, next_blk = self._read_meta_block(table_start, cur_blk)
            take = min(length - len(buf), len(blk) - cur_off)
            if take <= 0:
                cur_blk = next_blk
                cur_off = 0
                continue
            buf.extend(blk[cur_off : cur_off + take])
            cur_off += take
            if cur_off >= len(blk):
                cur_blk = next_blk
                cur_off = 0
        return bytes(buf), cur_blk, cur_off

    def _load_fragment_table(self) -> list[tuple[int, int]]:
        if self.fragment_count == 0 or self.frag_table == 0xFFFFFFFFFFFFFFFF:
            return []
        entries_per_blk = 8192 // 16
        num_ptrs = (self.fragment_count + entries_per_blk - 1) // entries_per_blk
        ptrs = struct.unpack_from(f"<{num_ptrs}Q", self.data, self.frag_table)
        entries: list[tuple[int, int]] = []
        for ptr in ptrs:
            blk, _ = self._read_meta_block(ptr, 0)
            for off in range(0, len(blk), 16):
                if len(entries) >= self.fragment_count:
                    break
                start, size_flags, _unused = struct.unpack_from("<QII", blk, off)
                entries.append((start, size_flags))
        return entries

    def _read_data_block(self, offset: int, size_flags: int) -> bytes:
        size = size_flags & 0x00FFFFFF
        if size == 0:
            return b"\x00" * self.block_size
        uncomp = bool(size_flags & 0x01000000)
        raw = self.data[offset : offset + size]
        return raw if uncomp else _decompress_block(raw, self.comp_id)

    def _read_fragment(self, frag_idx: int) -> bytes:
        if frag_idx in self._frag_cache:
            return self._frag_cache[frag_idx]
        start, size_flags = self._frag_entries[frag_idx]
        dec = self._read_data_block(start, size_flags)
        self._frag_cache[frag_idx] = dec
        return dec

    def _parse_inode(self, inode_ref: int) -> dict:
        blk_off = (inode_ref >> 16) & 0xFFFFFFFF
        in_off = inode_ref & 0xFFFF
        base, blk_off, in_off = self._read_meta_bytes(self.inode_table, blk_off, in_off, 16)
        itype, mode, _uid, _gid, _mtime, ino = struct.unpack("<HHHHII", base)

        if itype == 1:  # Basic dir
            rest, _, _ = self._read_meta_bytes(self.inode_table, blk_off, in_off, 16)
            dir_blk, _nlink, fsize, dir_off, _parent = struct.unpack("<IIHHI", rest)
            return {"type": "dir", "mode": mode, "dir_blk": dir_blk, "dir_off": dir_off, "size": fsize}
        if itype == 8:  # Extended dir
            rest, _, _ = self._read_meta_bytes(self.inode_table, blk_off, in_off, 24)
            _nlink, fsize, dir_blk, _parent, _idx_cnt, dir_off, _xattr = struct.unpack("<IIIIHHI", rest)
            return {"type": "dir", "mode": mode, "dir_blk": dir_blk, "dir_off": dir_off, "size": fsize}
        if itype == 2:  # Basic file
            rest, blk_off, in_off = self._read_meta_bytes(self.inode_table, blk_off, in_off, 16)
            blocks_start, frag_idx, frag_off, fsize = struct.unpack("<IIII", rest)
            num_blocks = fsize // self.block_size
            if frag_idx == 0xFFFFFFFF and (fsize % self.block_size):
                num_blocks += 1
            blk_sizes_raw, _, _ = self._read_meta_bytes(
                self.inode_table, blk_off, in_off, num_blocks * 4
            )
            blk_sizes = list(struct.unpack(f"<{num_blocks}I", blk_sizes_raw))
            return {
                "type": "file",
                "mode": mode,
                "blocks_start": blocks_start,
                "frag_idx": frag_idx,
                "frag_off": frag_off,
                "size": fsize,
                "blk_sizes": blk_sizes,
            }
        if itype == 9:  # Extended file
            rest, blk_off, in_off = self._read_meta_bytes(self.inode_table, blk_off, in_off, 40)
            blocks_start, fsize, _sparse, _nlink, frag_idx, frag_off, _xattr = struct.unpack(
                "<QQQIIII", rest
            )
            num_blocks = fsize // self.block_size
            if frag_idx == 0xFFFFFFFF and (fsize % self.block_size):
                num_blocks += 1
            blk_sizes_raw, _, _ = self._read_meta_bytes(
                self.inode_table, blk_off, in_off, num_blocks * 4
            )
            blk_sizes = list(struct.unpack(f"<{num_blocks}I", blk_sizes_raw))
            return {
                "type": "file",
                "mode": mode,
                "blocks_start": blocks_start,
                "frag_idx": frag_idx,
                "frag_off": frag_off,
                "size": fsize,
                "blk_sizes": blk_sizes,
            }
        if itype in (3, 10):  # Symlink
            rest, blk_off, in_off = self._read_meta_bytes(self.inode_table, blk_off, in_off, 8)
            _nlink, target_size = struct.unpack("<II", rest)
            target_raw, _, _ = self._read_meta_bytes(self.inode_table, blk_off, in_off, target_size)
            return {
                "type": "symlink",
                "mode": mode,
                "target": target_raw.decode("utf-8", errors="replace"),
            }
        return {"type": f"special_{itype}", "mode": mode}

    def _read_file_data(self, inode: dict) -> bytes:
        out = bytearray()
        pos = inode["blocks_start"]
        for sz_flags in inode["blk_sizes"]:
            out.extend(self._read_data_block(pos, sz_flags))
            pos += sz_flags & 0x00FFFFFF
        frag_idx = inode["frag_idx"]
        if frag_idx != 0xFFFFFFFF and frag_idx < len(self._frag_entries):
            rem = inode["size"] - len(out)
            if rem > 0:
                frag = self._read_fragment(frag_idx)
                foff = inode["frag_off"]
                out.extend(frag[foff : foff + rem])
        return bytes(out[: inode["size"]])

    def extract_to(
        self,
        dest_dir: Path,
        max_files: int = 4096,
        max_bytes: int = 64 * 1024 * 1024,
    ) -> dict[str, int]:
        """Extract regular files and safe relative symlinks into dest_dir with bomb guards."""
        dest_dir.mkdir(parents=True, exist_ok=True)
        stats = {"files": 0, "dirs": 0, "symlinks": 0, "bytes": 0}

        def _walk(inode_ref: int, rel_path: Path) -> None:
            if stats["files"] >= max_files or stats["bytes"] >= max_bytes:
                return
            inode = self._parse_inode(inode_ref)
            target = (dest_dir / rel_path).resolve()
            if dest_dir.resolve() not in target.parents and target != dest_dir.resolve():
                return

            if inode["type"] == "dir":
                target.mkdir(parents=True, exist_ok=True)
                stats["dirs"] += 1
                remaining = max(0, inode["size"] - 3)
                cur_blk = inode["dir_blk"]
                cur_off = inode["dir_off"]
                consumed = 0
                while consumed < remaining:
                    hdr_raw, cur_blk, cur_off = self._read_meta_bytes(
                        self.dir_table, cur_blk, cur_off, 12
                    )
                    consumed += 12
                    count_m1, start_blk, _base_ino = struct.unpack("<III", hdr_raw)
                    for _ in range(count_m1 + 1):
                        ent_raw, cur_blk, cur_off = self._read_meta_bytes(
                            self.dir_table, cur_blk, cur_off, 8
                        )
                        consumed += 8
                        in_off, _ino_delta, _etype, name_len_m1 = struct.unpack("<HhHH", ent_raw)
                        name_raw, cur_blk, cur_off = self._read_meta_bytes(
                            self.dir_table, cur_blk, cur_off, name_len_m1 + 1
                        )
                        consumed += name_len_m1 + 1
                        name = name_raw.decode("utf-8", errors="replace")
                        if not name or "/" in name or name in {".", ".."}:
                            continue
                        child_ref = (start_blk << 16) | in_off
                        _walk(child_ref, rel_path / name)
            elif inode["type"] == "file":
                if stats["bytes"] + inode["size"] > max_bytes:
                    return
                content = self._read_file_data(inode)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(content)
                try:
                    os.chmod(target, inode["mode"] & 0o777)
                except OSError:
                    pass
                stats["files"] += 1
                stats["bytes"] += len(content)
            elif inode["type"] == "symlink":
                link_target = inode["target"]
                if not target.exists() and not target.is_symlink():
                    try:
                        os.symlink(link_target, target)
                        stats["symlinks"] += 1
                    except OSError:
                        pass

        _walk(self.root_inode_ref, Path("."))
        return stats
