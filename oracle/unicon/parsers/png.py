"""PNG chunk inspection.

We delegate raster decoding to Pillow but keep a hand-written chunk
walker for two reasons:

  1. Pillow silently fixes/rejects some malformed chunks. A forensic
     tool must *report* malformed chunks, not hide them.
  2. We need offset+length metadata for every chunk so we can locate
     unusual ancillary chunks, suspicious tEXt payloads, or trailing
     bytes after IEND — none of which Pillow exposes conveniently.

The walker is defensive: every length comes from the file and is
validated against the buffer size. Truncated chunks produce a finding,
not a crash.
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass, field
from typing import Optional


PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


@dataclass
class PngChunk:
    name: str
    offset: int        # offset of the length field
    length: int
    crc: int
    crc_ok: bool
    data: bytes = b""
    data_offset: int = 0


@dataclass
class PngParseResult:
    valid_magic: bool
    chunks: list[PngChunk] = field(default_factory=list)
    ihdr: Optional[dict] = None
    anomalies: list[str] = field(default_factory=list)
    trailing_bytes: int = 0
    text_chunks: list[dict] = field(default_factory=list)  # decoded tEXt/zTXt/iTXt


def parse_png(data: bytes, base_offset: int = 0) -> PngParseResult:
    res = PngParseResult(valid_magic=data.startswith(PNG_MAGIC))
    if not res.valid_magic:
        res.anomalies.append("Buffer does not start with PNG magic; not a PNG.")
        return res
    if len(data) < 8 + 8 + 13 + 4:  # magic + IHDR len+name + 13 bytes + crc
        res.anomalies.append("PNG too small to contain IHDR.")
        return res

    pos = 8
    seen_iend = False
    while pos + 8 <= len(data):
        length = struct.unpack_from(">I", data, pos)[0]
        name = data[pos + 4: pos + 8].decode("latin-1", errors="replace")
        data_start = pos + 8
        data_end = data_start + length
        if data_end + 4 > len(data):
            res.anomalies.append(
                f"PNG chunk {name!r} at 0x{base_offset + pos:X} declares length "
                f"{length} but extends past EOF. Truncated."
            )
            # Stash a partial chunk so we can still inspect what's there.
            chunk = PngChunk(
                name=name, offset=base_offset + pos, length=length,
                crc=0, crc_ok=False, data=data[data_start:],
                data_offset=base_offset + data_start,
            )
            res.chunks.append(chunk)
            break

        chunk_data = data[data_start:data_end]
        crc_stored = struct.unpack_from(">I", data, data_end)[0]
        crc_calc = zlib.crc32(name.encode("latin-1", errors="replace") + chunk_data) & 0xFFFFFFFF
        crc_ok = crc_stored == crc_calc

        chunk = PngChunk(
            name=name, offset=base_offset + pos, length=length,
            crc=crc_stored, crc_ok=crc_ok, data=chunk_data,
            data_offset=base_offset + data_start,
        )
        res.chunks.append(chunk)

        if not crc_ok:
            res.anomalies.append(
                f"PNG chunk {name!r} at 0x{base_offset + pos:X} has a bad CRC "
                f"(stored {crc_stored:#010x}, computed {crc_calc:#010x}). "
                f"This can indicate tampering or a buggy encoder."
            )

        if name == "IHDR" and res.ihdr is None and len(chunk_data) >= 13:
            w, h, bd, ct, comp, filt, interlace = struct.unpack(">IIBBBBB", chunk_data[:13])
            res.ihdr = {
                "width": w, "height": h, "bit_depth": bd, "color_type": ct,
                "compression": comp, "filter": filt, "interlace": interlace,
                "offset": base_offset + pos, "chunk_index": len(res.chunks) - 1,
            }
        elif name == "tEXt":
            res.text_chunks.append(_decode_text_chunk(chunk_data))
        elif name == "zTXt":
            res.text_chunks.append(_decode_ztxt_chunk(chunk_data))
        elif name == "iTXt":
            res.text_chunks.append(_decode_itxt_chunk(chunk_data))

        if name == "IEND":
            seen_iend = True
            trailing = len(data) - (data_end + 4)
            if trailing > 0:
                res.trailing_bytes = trailing
                res.anomalies.append(
                    f"PNG has {trailing} trailing bytes after IEND chunk "
                    f"(ends 0x{base_offset + data_end + 4:X}, buffer is "
                    f"0x{base_offset + len(data):X}). Appended data is "
                    f"suspicious in a favicon."
                )
            break

        pos = data_end + 4  # skip CRC

    if not seen_iend:
        res.anomalies.append("PNG stream ended without an IEND chunk (truncated or malformed).")

    return res


def _decode_text_chunk(data: bytes) -> dict:
    null = data.find(b"\x00")
    if null < 0:
        return {"type": "tEXt", "key": data.decode("latin-1", errors="replace"), "value": ""}
    key = data[:null].decode("latin-1", errors="replace")
    val = data[null + 1:].decode("latin-1", errors="replace")
    return {"type": "tEXt", "key": key, "value": val}


def _decode_ztxt_chunk(data: bytes) -> dict:
    null = data.find(b"\x00")
    if null < 0:
        return {"type": "zTXt", "key": data.decode("latin-1", errors="replace"), "value": ""}
    key = data[:null].decode("latin-1", errors="replace")
    method = data[null + 1] if null + 1 < len(data) else 0
    comp = data[null + 2:]
    try:
        val = zlib.decompress(comp).decode("latin-1", errors="replace")
    except zlib.error as e:
        val = f"<zlib error: {e}>"
    return {"type": "zTXt", "key": key, "value": val, "method": method}


def _decode_itxt_chunk(data: bytes) -> dict:
    null = data.find(b"\x00")
    if null < 0:
        return {"type": "iTXt", "key": data.decode("latin-1", errors="replace"), "value": ""}
    key = data[:null].decode("utf-8", errors="replace")
    rest = data[null + 1:]
    if len(rest) < 5:
        return {"type": "iTXt", "key": key, "value": ""}
    comp_flag = rest[0]
    comp_method = rest[1]
    lang_null = rest[2:].find(b"\x00")
    if lang_null < 0:
        return {"type": "iTXt", "key": key, "value": ""}
    lang = rest[2:2 + lang_null].decode("latin-1", errors="replace")
    translated_start = 2 + lang_null + 1
    trans_null = rest[translated_start:].find(b"\x00")
    if trans_null < 0:
        return {"type": "iTXt", "key": key, "value": "", "language": lang}
    translated = rest[translated_start:translated_start + trans_null].decode("utf-8", errors="replace")
    text_start = translated_start + trans_null + 1
    text_bytes = rest[text_start:]
    if comp_flag == 1:
        try:
            text_bytes = zlib.decompress(text_bytes)
        except zlib.error as e:
            return {"type": "iTXt", "key": key, "value": f"<zlib error: {e}>",
                    "language": lang, "translated": translated}
    return {"type": "iTXt", "key": key, "value": text_bytes.decode("utf-8", errors="replace"),
            "language": lang, "translated": translated}
