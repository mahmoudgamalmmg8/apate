"""Pure-Python structural ELF header, ABI, float-ABI, and interpreter inspector.

Runs inside the disposable Tier S1 Analysis VM (never parses untrusted binaries on host).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any

ELF_MAGIC = b"\x7fELF"

_EM_MAP: dict[int, str] = {
    3: "x86",
    8: "mips",
    20: "ppc",
    21: "ppc64",
    40: "arm",
    62: "x86_64",
    183: "aarch64",
    243: "riscv",
}


@dataclass
class ELFInfo:
    isa: str
    bitness: int
    endianness: str
    abi: str
    elf_type: str
    interpreter: str | None
    e_machine: int
    e_flags: int
    header_span: str = "0x00..0x34"

    def to_dict(self) -> dict[str, Any]:
        return {
            "isa": self.isa,
            "bitness": self.bitness,
            "endianness": self.endianness,
            "abi": self.abi,
            "elf_type": self.elf_type,
            "interpreter": self.interpreter,
            "e_machine": self.e_machine,
            "e_flags": self.e_flags,
            "header_span": self.header_span,
        }


def inspect_elf_bytes(data: bytes) -> ELFInfo | None:
    """Parse ELF32/ELF64 headers and PT_INTERP without external native dependencies."""
    if len(data) < 52 or data[:4] != ELF_MAGIC:
        return None

    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return None

    bitness = 32 if ei_class == 1 else 64
    endian_char = "<" if ei_data == 1 else ">"
    endianness = "le" if ei_data == 1 else "be"

    if bitness == 32:
        e_type, e_machine, _e_ver, _e_entry, e_phoff, _e_shoff, e_flags, _eh, e_phentsize, e_phnum = (
            struct.unpack_from(f"{endian_char}HHIIIIIHHH", data, 16)
        )
        header_span = "0x00..0x34"
    else:
        if len(data) < 64:
            return None
        e_type, e_machine, _e_ver, _e_entry, e_phoff, _e_shoff, e_flags, _eh, e_phentsize, e_phnum = (
            struct.unpack_from(f"{endian_char}HHIQQQIHHH", data, 16)
        )
        header_span = "0x00..0x40"

    base_arch = _EM_MAP.get(e_machine, f"unknown_{e_machine}")
    abi = "standard"

    if base_arch == "mips":
        abi = "n32" if (e_flags & 0x20) else ("n64" if bitness == 64 else "o32")
        isa = f"mips{bitness}{endianness}_{abi}"
    elif base_arch == "arm":
        if e_flags & 0x00000400:
            abi = "gnueabihf"
            isa = f"arm{endianness}_hf"
        elif e_flags & 0x00000200:
            abi = "gnueabi"
            isa = f"arm{endianness}_sf"
        else:
            abi = "eabi"
            isa = f"arm{endianness}"
    elif base_arch == "aarch64":
        abi = "aapcs64"
        isa = f"aarch64_{endianness}"
    elif base_arch in {"x86", "x86_64"}:
        abi = "sysv"
        isa = base_arch
    else:
        isa = f"{base_arch}_{bitness}{endianness}"

    type_map = {1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}
    elf_type = type_map.get(e_type, f"OTHER_{e_type}")

    interpreter: str | None = None
    if e_phoff and e_phentsize and e_phnum and e_phnum < 256:
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if off + e_phentsize > len(data):
                break
            if bitness == 32:
                p_type, p_offset, _v, _p, p_filesz = struct.unpack_from(
                    f"{endian_char}IIIII", data, off
                )
            else:
                p_type, _flags, p_offset, _v, _p, p_filesz = struct.unpack_from(
                    f"{endian_char}IIQQQQ", data, off
                )
            if p_type == 3 and p_filesz > 0 and p_offset + p_filesz <= len(data):
                raw_interp = data[p_offset : p_offset + p_filesz].split(b"\x00", 1)[0]
                interpreter = raw_interp.decode("utf-8", errors="replace")
                break

    return ELFInfo(
        isa=isa,
        bitness=bitness,
        endianness=endianness,
        abi=abi,
        elf_type=elf_type,
        interpreter=interpreter,
        e_machine=e_machine,
        e_flags=e_flags,
        header_span=header_span,
    )
