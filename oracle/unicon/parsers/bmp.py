"""BMP/DIB parsing for BMP-backed ICO entries.

ICO resources can embed a BMP DIB (Device-Independent Bitmap). The format
differs from a standalone BMP file in two important ways:

  1. There is no 'BM' file header. The first bytes are the DIB header
     (BITMAPINFOHEADER) directly.
  2. The biHeight field is doubled — the lower half is the XOR image, the
     upper half is the AND (transparency) mask.

We only parse enough to validate dimensions, bit depth, compression, and
to surface anomalies. We do NOT decode pixels here — Pillow does that
correctly and securely, and we re-use its decoder for raster analysis.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field


@dataclass
class BmpInfo:
    width: int
    height: int           # raw (may be doubled for ICO mask)
    real_height: int      # height after mask split
    bit_depth: int
    compression: int
    colors_used: int
    header_size: int
    palette_offset: int
    pixel_offset: int
    anomalies: list[str] = field(default_factory=list)
    raw_header: bytes = b""


COMPRESSION_NAMES = {
    0: "BI_RGB (uncompressed)",
    1: "BI_RLE8",
    2: "BI_RLE4",
    3: "BI_BITFIELDS",
    4: "BI_JPEG",
    5: "BI_PNG",
}


def parse_bmp_dib(data: bytes, base_offset: int = 0) -> BmpInfo:
    anomalies: list[str] = []
    if len(data) < 8:
        return BmpInfo(0, 0, 0, 0, 0, 0, 0, 0, 0,
                       anomalies=["BMP DIB too small (<8 bytes)."], raw_header=data)
    header_size = struct.unpack_from("<I", data, 0)[0]
    if header_size < 12:
        anomalies.append(f"BMP DIB header size {header_size} is implausibly small.")
        return BmpInfo(0, 0, 0, 0, 0, 0, header_size, 0, 0, anomalies=anomalies,
                       raw_header=data[:header_size] if header_size <= len(data) else data)

    if header_size > len(data):
        anomalies.append(
            f"BMP DIB header declares size {header_size} but only {len(data)} "
            f"bytes are available. Truncated."
        )
        header_size = len(data)

    width = struct.unpack_from("<i", data, 4)[0]
    height = struct.unpack_from("<i", data, 8)[0]
    # planes @ 12, bit_count @ 14
    bit_depth = struct.unpack_from("<H", data, 14)[0] if len(data) >= 16 else 0
    compression = struct.unpack_from("<I", data, 16)[0] if len(data) >= 20 else 0
    colors_used = struct.unpack_from("<I", data, 32)[0] if len(data) >= 36 else 0

    real_height = abs(height) // 2 if height > 0 else abs(height)

    palette_offset = header_size
    # BITMAPINFOHEADER (40) -> no explicit pixel offset; compute.
    pixel_offset = header_size + (colors_used * 4 if colors_used else
                                  ((1 << bit_depth) * 4 if bit_depth <= 8 else 0))

    if bit_depth not in (0, 1, 2, 4, 8, 16, 24, 32):
        anomalies.append(f"BMP bit depth {bit_depth} is unusual.")

    if compression != 0 and compression != 3:
        anomalies.append(
            f"BMP compression {compression} ({COMPRESSION_NAMES.get(compression, '?')}) "
            f"is unusual inside an ICO and may hide encoded payloads."
        )

    if colors_used > (1 << bit_depth) and bit_depth <= 8:
        anomalies.append(
            f"BMP colors_used ({colors_used}) exceeds 2**bit_depth "
            f"({1 << bit_depth}); inconsistent palette."
        )

    return BmpInfo(
        width=width, height=height, real_height=real_height,
        bit_depth=bit_depth, compression=compression, colors_used=colors_used,
        header_size=header_size, palette_offset=base_offset + palette_offset,
        pixel_offset=base_offset + pixel_offset,
        anomalies=anomalies, raw_header=data[:header_size],
    )
