"""ICO / CUR container parser.

The ICO format is deceptively simple. The header is 6 bytes, each
directory entry is 16 bytes, and each entry points at an image blob
(PNG-encoded or BMP/DIB-encoded). Because the format is so permissive, it
is a favourite hiding place for:

  - Bogus offsets that overlap or extend past EOF
  - "Gaps" between the declared end of the last resource and the real EOF
  - Appended data after a structurally-valid icon
  - Duplicate or impossible dimensions
  - Entry widths that disagree with the embedded image's actual size

This parser does NOT trust the header. It cross-checks every offset and
length against the real file size, validates the embedded image magic,
flags inconsistencies, and returns a structured result plus a list of
anomalies. Image decoding is delegated to Pillow where the embedded
payload is a real image; we do NOT roll our own raster decoder.

Reference: https://en.wikipedia.org/wiki/ICO_(file_format)
"""

from __future__ import annotations

import io
import struct
from dataclasses import dataclass, field
from typing import Optional

from ..core.models import ResourceRecord


ICONDIR = b"\x00\x00"  # reserved
TYPE_ICON = 1
TYPE_CURSOR = 2
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
BMP_MAGIC_PREFIXES = (b"\x28\x00\x00\x00", b"\x00\x00\x28\x00")  # BITMAPINFOHEADER variants


@dataclass
class IconHeader:
    reserved: int
    type_id: int
    count: int


@dataclass
class IconDirEntry:
    width: int
    height: int
    color_count: int
    reserved: int
    planes: int
    bit_count: int
    data_size: int
    data_offset: int


@dataclass
class IcoParseResult:
    header: IconHeader
    entries: list[IconDirEntry] = field(default_factory=list)
    resources: list[ResourceRecord] = field(default_factory=list)
    anomalies: list[str] = field(default_factory=list)
    trailing_bytes: int = 0
    gaps: list[tuple[int, int]] = field(default_factory=list)
    overlaps: list[tuple[int, int]] = field(default_factory=list)
    truncated: bool = False


def _safe_read(buf: bytes, offset: int, length: int, anomalies: list[str], what: str) -> Optional[bytes]:
    if offset < 0:
        anomalies.append(f"Negative offset ({offset}) while reading {what}")
        return None
    if offset + length > len(buf):
        anomalies.append(
            f"Out-of-bounds read while reading {what}: "
            f"need 0x{offset:X}..0x{offset + length:X}, file is 0x{len(buf):X}"
        )
        return None
    return buf[offset: offset + length]


def parse_ico(data: bytes) -> IcoParseResult:
    anomalies: list[str] = []
    if len(data) < 6:
        return _truncated_result(data, anomalies)

    reserved, type_id, count = struct.unpack_from("<HHH", data, 0)
    header = IconHeader(reserved=reserved, type_id=type_id, count=count)

    if reserved != 0:
        anomalies.append(
            f"ICO reserved field is {reserved}, expected 0 (spec requires zero)"
        )
    if type_id not in (TYPE_ICON, TYPE_CURSOR):
        anomalies.append(
            f"ICO type field is {type_id}; expected 1 (icon) or 2 (cursor). "
            f"File may be mislabeled or polyglot."
        )

    # Defensive cap: a pathological count should not cause us to read past EOF.
    dir_bytes_needed = 6 + count * 16
    if count > 0xFFFF:
        anomalies.append(f"Absurd resource count {count}; capping to readable entries.")
    if dir_bytes_needed > len(data):
        # Truncated header — read as many entries as we can.
        real_count = max(0, (len(data) - 6) // 16)
        anomalies.append(
            f"Directory declares {count} entries but only {real_count} fit before EOF; "
            f"file is truncated."
        )
        count = real_count

    result = IcoParseResult(header=header)
    result.anomalies.extend(anomalies)

    seen_ranges: list[tuple[int, int, int]] = []  # (offset, end, idx)

    for i in range(count):
        base = 6 + i * 16
        chunk = _safe_read(data, base, 16, result.anomalies, f"directory entry {i}")
        if chunk is None:
            result.truncated = True
            break
        (width_b, height_b, color_count, reserved_b, planes, bit_count,
         data_size, data_offset) = struct.unpack("<BBBBHHII", chunk)

        # Width/height byte of 0 means 256 (per spec).
        width = 256 if width_b == 0 else width_b
        height = 256 if height_b == 0 else height_b

        entry = IconDirEntry(
            width=width, height=height, color_count=color_count,
            reserved=reserved_b, planes=planes, bit_count=bit_count,
            data_size=data_size, data_offset=data_offset,
        )
        result.entries.append(entry)

        if reserved_b != 0:
            result.anomalies.append(
                f"Entry {i}: reserved byte is {reserved_b} (expected 0)"
            )

        # Pull the blob; tolerate bogus offsets/lengths gracefully.
        blob = _safe_read(
            data, data_offset, data_size, result.anomalies,
            f"resource {i} (declared offset 0x{data_offset:X}, size 0x{data_size:X})",
        )
        if blob is None:
            # Read as much as exists, mark truncated.
            available = max(0, len(data) - data_offset) if data_offset < len(data) else 0
            if data_offset < len(data):
                blob = data[data_offset: data_offset + available]
                result.anomalies.append(
                    f"Entry {i}: declared size 0x{data_size:X} exceeds EOF; "
                    f"recovered {len(blob)} bytes (truncated)."
                )
                result.truncated = True
            else:
                blob = b""
                result.anomalies.append(
                    f"Entry {i}: offset 0x{data_offset:X} is past EOF; resource is empty."
                )

        kind = _classify_blob(blob)
        rec = ResourceRecord(
            index=i, kind=kind, offset=data_offset, length=data_size,
            width=width, height=height, bit_depth=bit_count,
            color_count=color_count, hotspot_x=planes if type_id == TYPE_CURSOR else 0,
            hotspot_y=bit_count if type_id == TYPE_CURSOR else 0,
            data=blob,
        )
        # Sanity: does the blob's embedded dimensions match the dir entry?
        _cross_check_dimensions(rec, entry, result.anomalies)
        result.resources.append(rec)
        seen_ranges.append((data_offset, data_offset + data_size, i))

    # ---- Structural integrity sweep ------------------------------------- #
    seen_ranges.sort()
    # Overlap detection
    for j in range(1, len(seen_ranges)):
        off_prev, end_prev, idx_prev = seen_ranges[j - 1]
        off_cur, end_cur, idx_cur = seen_ranges[j]
        if off_cur < end_prev:
            result.overlaps.append((idx_prev, idx_cur))
            result.anomalies.append(
                f"Resource {idx_prev} (0x{off_prev:X}..0x{end_prev:X}) overlaps "
                f"resource {idx_cur} starting at 0x{off_cur:X}. Overlapping ICO "
                f"resources are unusual and can hide appended payloads."
            )

    # Gaps: any byte between directory end and first resource / between
    # resources that is not covered by an entry.
    dir_end = 6 + count * 16
    if seen_ranges:
        # Gap between directory and first resource
        first_off = seen_ranges[0][0]
        if first_off > dir_end:
            result.gaps.append((dir_end, first_off))
            result.anomalies.append(
                f"Uncovered gap of {first_off - dir_end} bytes between directory "
                f"end (0x{dir_end:X}) and first resource (0x{first_off:X}). May "
                f"contain hidden data."
            )
        for j in range(1, len(seen_ranges)):
            off_prev, end_prev, _ = seen_ranges[j - 1]
            off_cur, _, _ = seen_ranges[j]
            if off_cur > end_prev:
                result.gaps.append((end_prev, off_cur))
                result.anomalies.append(
                    f"Gap of {off_cur - end_prev} bytes between resources "
                    f"at 0x{end_prev:X}..0x{off_cur:X}."
                )
        last_off, last_end, _ = seen_ranges[-1]
        if last_end < len(data):
            result.trailing_bytes = len(data) - last_end
            result.anomalies.append(
                f"{result.trailing_bytes} trailing bytes after last declared "
                f"resource (ends 0x{last_end:X}, file is 0x{len(data):X}). "
                f"Trailing data is a common place to smuggle appended payloads."
            )
    else:
        if dir_end < len(data):
            result.trailing_bytes = len(data) - dir_end
            result.anomalies.append(
                f"{result.trailing_bytes} bytes after directory but no "
                f"resources declared."
            )

    return result


def _classify_blob(blob: bytes) -> str:
    if not blob:
        return "unknown"
    if blob.startswith(PNG_MAGIC):
        return "png"
    # BMP/DIB: BITMAPINFOHEADER starts with 0x28 0x00 0x00 0x00 (40-byte header)
    if len(blob) >= 4 and blob[:4] == b"\x28\x00\x00\x00":
        return "bmp"
    # Some encoders use BITMAPINFOHEADER with different sizes (108/124 for v4/v5)
    if len(blob) >= 4 and blob[1:4] == b"\x00\x00\x00" and blob[0] in (0x6C, 0x7C, 0x28):
        return "bmp"
    return "unknown"


def _cross_check_dimensions(rec: ResourceRecord, entry: IconDirEntry, anomalies: list[str]) -> None:
    """Compare the directory-declared dimensions against the embedded image."""
    if rec.kind == "png" and len(rec.data) >= 24:
        # PNG IHDR: width & height are big-endian uint32 at offset 16.
        try:
            w, h = struct.unpack(">II", rec.data[16:24])
            # ICO stores PNG height as the real height (no double-counting).
            if w != entry.width or (h not in (entry.height, entry.height * 2)):
                anomalies.append(
                    f"Entry {rec.index}: directory says {entry.width}x{entry.height}, "
                    f"embedded PNG IHDR says {w}x{h}. Mismatch may be benign "
                    f"(legacy encoders) but warrants review."
                )
        except struct.error:
            pass
    elif rec.kind == "bmp" and len(rec.data) >= 12:
        # BMP DIB header: width (int32 @8), height (int32 @12). ICO BMPs use
        # doubled height to encode the AND mask.
        try:
            w = struct.unpack_from("<i", rec.data, 4)[0]
            h = struct.unpack_from("<i", rec.data, 8)[0]
            real_h = abs(h) // 2  # strip mask
            if w != entry.width or real_h != entry.height:
                anomalies.append(
                    f"Entry {rec.index}: directory says {entry.width}x{entry.height}, "
                    f"embedded BMP header says {w}x{real_h} (raw height {h})."
                )
        except struct.error:
            pass


def _truncated_result(data: bytes, anomalies: list[str]) -> IcoParseResult:
    anomalies.append(f"File is too small to contain an ICO header ({len(data)} bytes < 6).")
    header = IconHeader(reserved=0, type_id=0, count=0)
    r = IcoParseResult(header=header)
    r.anomalies = anomalies
    r.truncated = True
    return r


def looks_like_ico(data: bytes) -> bool:
    if len(data) < 6:
        return False
    reserved, type_id, _ = struct.unpack_from("<HHH", data, 0)
    return reserved == 0 and type_id in (TYPE_ICON, TYPE_CURSOR)
