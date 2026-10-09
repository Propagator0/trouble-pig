"""Small helpers for producing auditable evidence snippets.

Forensic evidence is only as good as its traceability. Every suspicious
byte should be accompanied by its offset, length, and a readable preview.
This module centralises hex-dumping and offset formatting so every analyzer
emits consistent evidence.
"""

from __future__ import annotations

from typing import Optional


def hexdump(data: bytes, offset: int = 0, length: int = 64, base: int = 0) -> str:
    """Return a compact `xxd`-style hex+ascii preview of `data[base:base+length]`.

    Produces something like:
        0000: 89 50 4E 47 0D 0A 1A 0A  ......PNG
    """
    chunk = data[base: base + length]
    if not chunk:
        return ""
    lines: list[str] = []
    for i in range(0, len(chunk), 16):
        row = chunk[i: i + 16]
        hex_part = " ".join(f"{b:02X}" for b in row)
        hex_part = hex_part.ljust(16 * 3 - 1)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        lines.append(f"{offset + i:04X}: {hex_part}  {ascii_part}")
    return "\n".join(lines)


def hex_preview(data: bytes, length: int = 16) -> str:
    """Short space-separated hex preview, e.g. `89 50 4E 47 0D 0A 1A 0A`."""
    return " ".join(f"{b:02X}" for b in data[:length])


def offset_range(offset: Optional[int], length: Optional[int]) -> str:
    if offset is None:
        return "unknown"
    if length is None:
        return f"0x{offset:X}"
    return f"0x{offset:X}+0x{length:X} (ends 0x{offset + length:X})"


def printable_ratio(data: bytes, length: int = 4096) -> float:
    """Fraction of bytes that are printable ASCII in the first `length` bytes."""
    if not data:
        return 0.0
    sample = data[:length]
    if not sample:
        return 0.0
    printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
    return printable / len(sample)
