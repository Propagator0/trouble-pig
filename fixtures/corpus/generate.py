"""Generate the UNICON test corpus.

Produces a variety of icon files in `corpus/`:

  - normal_16x16.ico         — clean BMP-backed ICO
  - png_256.ico              — clean PNG-backed ICO
  - multi_res.ico            — multi-resolution icon (16,32,48,256)
  - corrupted_header.ico     — bogus header fields
  - truncated.ico            — directory declares 3 entries, only 1 fits
  - appended_pe.ico          — clean ICO + appended MZ payload
  - appended_zip.ico         — clean ICO + appended ZIP archive
  - suspicious_strings.ico   — clean ICO + URL/Powershell/base64 strings
  - high_entropy_blob.ico    — clean ICO + high-entropy random bytes
  - lsb_stego.ico            — PNG-backed ICO with LSB-encoded payload
  - polyglot_png_ico.png     — file labelled .png but is also an ICO container
  - duplicate_resources.ico  — two byte-identical resource entries
  - bad_png_crc.ico          — PNG-backed with corrupted chunk CRC

Run: `python corpus/generate.py`
"""

from __future__ import annotations

import io
import os
import random
import struct
import sys
import zipfile
from pathlib import Path

from PIL import Image


OUT = Path(__file__).parent
random.seed(1337)


# --------------------------------------------------------------------------- #
# Helpers                                                                      #
# --------------------------------------------------------------------------- #

def _png_bytes(size=(16, 16), color=(80, 160, 90, 255)) -> bytes:
    img = Image.new("RGBA", size, color)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _bmp_dib_bytes(size=(16, 16)) -> bytes:
    """Build a minimal BMP DIB suitable for embedding in an ICO (no 'BM' header).

    For 32-bit ICO BMPs, the AND mask is redundant (alpha provides
    transparency) and Pillow rejects it as trailing data, so we omit it.
    """
    w, h = size
    pixel_size = w * h * 4
    header = struct.pack(
        "<IiiHHIIiiII",
        40,            # biSize
        w, h * 2,      # width, doubled height (spec; XOR + AND mask)
        1,             # planes
        32,            # bit count
        0,             # compression
        pixel_size,     # image size (just XOR pixels)
        0, 0,          # x/y ppm
        0, 0,           # colors used / important
    )
    # XOR pixels (BGRA), bottom-up
    pixels = b""
    for y in range(h - 1, -1, -1):
        for x in range(w):
            r = (x * 16 + y * 8) & 0xFF
            g = (y * 12) & 0xFF
            b = (x * 8 + y * 4) & 0xFF
            pixels += bytes((b, g, r, 255))
    return header + pixels


def _build_ico(entries: list[tuple[bytes, int, int]]) -> bytes:
    """Build an ICO file from a list of (resource_bytes, width, height)."""
    count = len(entries)
    header = struct.pack("<HHH", 0, 1, count)
    dir_bytes = bytearray(header)
    data_blob = bytearray()
    offset = 6 + count * 16
    for blob, w, h in entries:
        bit_depth = 32
        # Width byte: 0 means 256; cap at 255
        w_b = 0 if w == 256 else w
        h_b = 0 if h == 256 else h
        entry = struct.pack(
            "<BBBBHHII",
            w_b, h_b, 0, 0, 1, bit_depth,
            len(blob), offset,
        )
        dir_bytes += entry
        data_blob += blob
        offset += len(blob)
    return bytes(dir_bytes) + bytes(data_blob)


# --------------------------------------------------------------------------- #
# Generators                                                                   #
# --------------------------------------------------------------------------- #

def normal_16x16():
    blob = _bmp_dib_bytes((16, 16))
    data = _build_ico([(blob, 16, 16)])
    (OUT / "normal_16x16.ico").write_bytes(data)


def png_256():
    png = _png_bytes((256, 256), (90, 60, 200, 255))
    data = _build_ico([(png, 256, 256)])
    (OUT / "png_256.ico").write_bytes(data)


def multi_res():
    e1 = _bmp_dib_bytes((16, 16))
    e2 = _bmp_dib_bytes((32, 32))
    e3 = _bmp_dib_bytes((48, 48))
    e4 = _png_bytes((256, 256))
    data = _build_ico([(e1, 16, 16), (e2, 32, 32), (e3, 48, 48), (e4, 256, 256)])
    (OUT / "multi_res.ico").write_bytes(data)


def corrupted_header():
    blob = _bmp_dib_bytes((16, 16))
    data = bytearray(_build_ico([(blob, 16, 16)]))
    # Set reserved to non-zero (offset 0,1)
    data[0] = 0xFF
    (OUT / "corrupted_header.ico").write_bytes(bytes(data))


def truncated():
    """A genuinely truncated ICO: header declares 3 entries but the file
    ends partway through the first resource."""
    blob = _bmp_dib_bytes((16, 16))
    full = bytearray(_build_ico([(blob, 16, 16)]))
    struct.pack_into("<H", full, 4, 3)  # claim 3 entries
    # Cut the file off partway through the first resource so the
    # declared resource size exceeds the available bytes.
    cut = 6 + 16 + len(blob) // 3
    (OUT / "truncated.ico").write_bytes(bytes(full[:cut]))


def appended_pe():
    blob = _bmp_dib_bytes((16, 16))
    base = _build_ico([(blob, 16, 16)])
    # Minimal fake PE: MZ + e_lfanew pointing at PE\0\0
    pe = bytearray(b"MZ" + b"\x00" * 0x3E)  # 0x40 bytes total
    struct.pack_into("<I", pe, 0x3C, 0x40)
    pe += b"PE\x00\x00"
    pe += b"\x00" * 64
    (OUT / "appended_pe.ico").write_bytes(base + bytes(pe))


def appended_zip():
    blob = _bmp_dib_bytes((16, 16))
    base = _build_ico([(blob, 16, 16)])
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("payload.txt", "hidden payload inside appended zip")
    (OUT / "appended_zip.ico").write_bytes(base + buf.getvalue())


def suspicious_strings():
    blob = _bmp_dib_bytes((16, 16))
    base = _build_ico([(blob, 16, 16)])
    # A 60-char base64 block (above the 40-char detection threshold) that
    # decodes to "UNICON hidden payload for testing"
    import base64
    b64 = base64.b64encode(b"UNICON hidden payload for testing -- rebel bytes!").decode()
    extra = (f"powershell -enc {b64}\n".encode()
             + b"http://evil.example.com/payload\n"
             + b"<script>eval(atob('base64payload'))</script>\n"
             + b"HKLM\\Software\\Classes\\exefile\n")
    (OUT / "suspicious_strings.ico").write_bytes(base + extra)


def high_entropy_blob():
    blob = _bmp_dib_bytes((16, 16))
    base = _build_ico([(blob, 16, 16)])
    extra = bytes(random.getrandbits(8) for _ in range(2048))
    (OUT / "high_entropy_blob.ico").write_bytes(base + extra)


def lsb_stego():
    """PNG-backed ICO with a high-density LSB-encoded payload in the red
    channel. The base image is a solid mid-gray (all LSBs 0) so the payload
    stands out clearly in the R channel's LSB plane."""
    img = Image.new("RGB", (64, 64), (128, 128, 128))
    px = img.load()
    # Embed a high-entropy random payload across ALL pixels' R-channel LSB.
    payload = bytes(random.getrandbits(8) for _ in range(64 * 64 // 8))
    bits = []
    for byte in payload:
        for i in range(8):
            bits.append((byte >> i) & 1)
    idx = 0
    for y in range(64):
        for x in range(64):
            r, g, b = px[x, y]
            r = (r & 0xFE) | bits[idx]
            idx += 1
            px[x, y] = (r, g, b)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    png = buf.getvalue()
    data = _build_ico([(png, 64, 64)])
    (OUT / "lsb_stego.ico").write_bytes(data)


def polyglot_png_ico():
    """An ICO file that also starts with valid PNG magic? Not exactly, but
    we craft an .png file that is structurally an ICO container. This
    exercises extension-mismatch detection."""
    blob = _bmp_dib_bytes((16, 16))
    data = _build_ico([(blob, 16, 16)])
    (OUT / "polyglot_png_ico.png").write_bytes(data)


def duplicate_resources():
    blob = _bmp_dib_bytes((16, 16))
    data = _build_ico([(blob, 16, 16), (blob, 16, 16)])
    (OUT / "duplicate_resources.ico").write_bytes(data)


def bad_png_crc():
    png = bytearray(_png_bytes((32, 32)))
    # Corrupt the CRC of the IHDR chunk: find IEND? find IHDR at offset 12-16
    # The first chunk is at offset 8: length(4) + name(4) + data(13) + crc(4)
    # CRC starts at offset 8 + 4 + 4 + 13 = 29
    png[29] ^= 0xFF
    data = _build_ico([(bytes(png), 32, 32)])
    (OUT / "bad_png_crc.ico").write_bytes(data)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    print(f"Generating corpus in {OUT}")
    normal_16x16()
    png_256()
    multi_res()
    corrupted_header()
    truncated()
    appended_pe()
    appended_zip()
    suspicious_strings()
    high_entropy_blob()
    lsb_stego()
    polyglot_png_ico()
    duplicate_resources()
    bad_png_crc()
    print(f"Generated {len(list(OUT.glob('*')))} files")


if __name__ == "__main__":
    main()
