"""Pure-Python NAND UBI (Unsorted Block Images) volume reassembler.

Modern NAND-flash routers and IP cameras (Broadcom bcm53xx, MediaTek filogic, Qualcomm IPQ,
ASUS, Netgear, OpenWrt) store SquashFS root filesystems inside UBI volumes split across
128 KiB physical eraseblocks (PEBs) with `UBI#` EC headers and `UBI!` VID headers.
Carving raw `hsqs` bytes directly corrupts the SquashFS across PEB boundaries.

This module strips EC+VID headers and reassembles each UBI volume in exact logical
eraseblock (`lnum`) order with zero host sudo or kernel `ubi`/`nandsim` modules.
"""

from __future__ import annotations

import struct
from collections import defaultdict

UBI_EC_MAGIC = b"UBI#"
UBI_VID_MAGIC = b"UBI!"


def _detect_peb_size(data: bytes, start: int) -> int:
    """Detect physical eraseblock (PEB) stride between consecutive `UBI#` EC headers."""
    for stride in (131072, 65536, 262144, 524288):
        if start + stride + 4 <= len(data) and data[start + stride : start + stride + 4] == UBI_EC_MAGIC:
            return stride
    # Scan for next UBI# occurrence aligned to 4 KiB
    nxt = data.find(UBI_EC_MAGIC, start + 4096)
    if nxt != -1 and (nxt - start) % 4096 == 0:
        return nxt - start
    return 131072


def extract_ubi_volumes(data: bytes, start_offset: int | None = None) -> dict[int, bytes]:
    """Reassemble all non-internal UBI volumes from raw firmware bytes.

    Returns `{vol_id: contiguous_volume_bytes}`.
    """
    pos = start_offset if start_offset is not None else data.find(UBI_EC_MAGIC)
    if pos == -1 or pos + 64 > len(data):
        return {}

    peb_size = _detect_peb_size(data, pos)
    vol_lebs: dict[int, dict[int, bytes]] = defaultdict(dict)

    cur = pos
    while cur + 64 <= len(data):
        if data[cur : cur + 4] != UBI_EC_MAGIC:
            cur += peb_size
            continue

        # UBI EC header (big-endian): magic(4), version(1), pad(3), ec(8), vid_hdr_offset(4), data_offset(4)
        _magic, _ver, _ec, vid_off, data_off = struct.unpack_from(">4sB3xQII", data, cur)
        if vid_off == 0 or data_off == 0 or data_off >= peb_size:
            cur += peb_size
            continue

        vid_pos = cur + vid_off
        if vid_pos + 64 <= len(data) and data[vid_pos : vid_pos + 4] == UBI_VID_MAGIC:
            # UBI VID header (big-endian):
            # magic(4), ver(1), vol_type(1), copy_flag(1), compat(1), vol_id(4), lnum(4), pad(4), data_size(4)
            _vm, _vver, _vtype, _cflag, _compat, vol_id, lnum, _pad, data_size = struct.unpack_from(
                ">4sBBBBIIII", data, vid_pos
            )
            # Skip internal UBI layout volumes (vol_id >= 0x7FFFEFFF)
            if vol_id < 0x7FFE0000:
                leb_cap = peb_size - data_off
                chunk_end = min(len(data), cur + data_off + leb_cap)
                chunk = data[cur + data_off : chunk_end]
                if data_size > 0 and data_size < len(chunk):
                    chunk = chunk[:data_size]
                vol_lebs[vol_id][lnum] = chunk

        cur += peb_size

    volumes: dict[int, bytes] = {}
    for vol_id, lebs in vol_lebs.items():
        if not lebs:
            continue
        max_lnum = max(lebs.keys())
        # Keep volume order strictly by lnum
        ordered = bytearray()
        for idx in range(max_lnum + 1):
            if idx in lebs:
                ordered.extend(lebs[idx])
        volumes[vol_id] = bytes(ordered)
    return volumes
