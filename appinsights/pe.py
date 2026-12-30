"""Reads the memory protections a Windows program was built with, straight from its file header."""
from __future__ import annotations

import struct
from dataclasses import dataclass

HIGH_ENTROPY_VA = 0x0020
DYNAMIC_BASE = 0x0040
NX_COMPAT = 0x0100
GUARD_CF = 0x4000


@dataclass(frozen=True)
class Protections:
    bits: int               # 32 or 64
    aslr: bool              # loads at an unpredictable address
    high_entropy: bool      # ... chosen from the full 64-bit range
    dep: bool               # data can't be run as code
    cfg: bool               # checks indirect calls (Control Flow Guard)
    dotnet: bool


def read_protections(path: str) -> Protections | None:
    """None if the file can't be read or isn't a Windows program."""
    try:
        with open(path, "rb") as file:
            head = file.read(4096)
            if head[:2] != b"MZ" or len(head) < 64:
                return None
            offset = struct.unpack_from("<I", head, 0x3C)[0]
            if offset + 264 > len(head):
                file.seek(offset)
                head, offset = file.read(264), 0
    except OSError:
        return None
    return parse_protections(head, offset)


def parse_protections(data: bytes, offset: int) -> Protections | None:
    if data[offset:offset + 4] != b"PE\0\0" or len(data) < offset + 24 + 72:
        return None
    optional = offset + 24
    magic = struct.unpack_from("<H", data, optional)[0]
    if magic not in (0x10B, 0x20B):
        return None
    wide = magic == 0x20B
    flags = struct.unpack_from("<H", data, optional + 70)[0]
    # The 15th data directory points at the .NET header
    directory = optional + (112 if wide else 96) + 14 * 8
    dotnet = len(data) >= directory + 8 and struct.unpack_from("<I", data, directory)[0] != 0
    return Protections(bits=64 if wide else 32, aslr=bool(flags & DYNAMIC_BASE),
                       high_entropy=bool(flags & HIGH_ENTROPY_VA), dep=bool(flags & NX_COMPAT),
                       cfg=bool(flags & GUARD_CF), dotnet=dotnet)
