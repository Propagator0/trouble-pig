"""Export oracle reports as canonical sigil/1 JSON — the parity baseline.

The oracle's raw Report (`unicon analyze --json`) is NOT sigil/1: it uses
its own key names (detected_type, mime_detected, peak_window_entropy, ...),
carries unicon_version/map_points/duration_ms, and has full paths in
`source`. This maps it onto the sigil/1 contract the engine emits
(engine/src/pipeline/runner.ts + engine/src/serializer/canonical.ts).

The previous expected files were produced by a converter that looked up the
sigil/1 names on the raw report and fell back to defaults, which is why they
had detected_format="unknown", mime_by_magic=null, peak_window=0.

Run from the repo root:
    PYTHONPATH=oracle python3 oracle/scripts/export_sigil.py \
        fixtures/corpus/{normal_16x16,appended_pe,appended_zip,bad_png_crc,corrupted_header,truncated}.ico
Writes fixtures/expected/<name>.json.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from unicon.config import default_config
from unicon.core.pipeline import analyze

ROOT = Path(__file__).resolve().parents[2]
IGNORE = "__PARITY_IGNORE__"

FINDING_KEY_ORDER = [
    "id", "analyzer", "finding_type", "headline",
    "description", "severity", "confidence", "detection",
    "offset", "length", "resource_index",
    "evidence", "extracted", "recommendation", "tags",
]

# Fixed table matching engine identification.ts. Python's mimetypes reads
# /etc/mime.types, so its answer varies by machine (.ico is
# image/vnd.microsoft.icon on some systems, image/x-icon on others).
MIME_BY_EXT = {".ico": "image/x-icon", ".png": "image/png"}

# Same mapping as engine identification.ts (including jpeg -> "png").
FORMAT_BY_KIND = {"ico": "ico", "png": "png", "gif": "gif", "webp": "webp", "jpeg": "png"}


def _r4(x: Any) -> Any:
    return round(x, 4) if isinstance(x, float) else x


def _load_headlines() -> dict[str, str]:
    catalog = json.loads((ROOT / "catalog" / "findings.json").read_text(encoding="utf-8"))
    return {e["finding_type"]: e["headline"] for e in catalog["findings"]}


def _file_identity(ident: dict, findings: list[dict]) -> dict:
    ext = ident.get("extension") or ""
    kind = ident.get("detected_type", "unknown")
    return {
        "filename": ident.get("name"),
        "size": ident.get("size"),
        "detected_format": FORMAT_BY_KIND.get(kind, "unknown"),
        "declared_extension": ext or None,
        "mime_by_extension": MIME_BY_EXT.get(ext, "application/octet-stream"),
        "mime_by_magic": ident.get("mime_detected"),
        "is_polyglot_suspect": any(f["finding_type"] == "extension_mismatch" for f in findings),
        "sniff_confidence": "high" if kind != "unknown" else "low",
    }


def _finding(f: dict, headlines: dict[str, str]) -> dict:
    f = dict(f)
    # Same rule as engine finding-factory.ts: catalog headline, else description[:80]
    f["headline"] = headlines.get(f["finding_type"], f["description"][:80])
    return {k: f.get(k) for k in FINDING_KEY_ORDER}


def _entropy(e: dict, watermark: float) -> dict:
    # Mirrors runner.ts (hotspots from map_points) + canonical.ts canonicalEntropy
    hotspots = [
        {"offset": off, "bits_per_byte": _r4(bpb)}
        for off, bpb in e.get("map_points", [])
        if bpb >= watermark
    ][:3]
    return {
        "file_entropy": _r4(e.get("file_entropy")),
        "peak_window": _r4(e.get("peak_window_entropy")),
        "mean_window": _r4(e.get("mean_window_entropy")),
        "window_size": e.get("window_size", 256),
        "hotspots": hotspots,
        "per_resource": [
            {k: _r4(v) for k, v in pr.items()} for pr in e.get("per_resource", [])
        ],
    }


def _risk(ra: dict) -> dict:
    return {
        "overall_severity": ra.get("overall_severity", "Informational"),
        "weighted_score": ra.get("weighted_score", 0),
        "confidence_weighted_score": _r4(ra.get("confidence_weighted_score", 0)),
        "findings_by_severity": ra.get("findings_by_severity", {}),
        "findings_by_analyzer": ra.get("findings_by_analyzer", {}),
        "total_findings": ra.get("total_findings", 0),
        "narrative": ra.get("narrative", ""),
    }


def to_sigil(raw: dict, headlines: dict[str, str], watermark: float) -> dict:
    return {
        "schema_version": "sigil/1",
        "report_id": IGNORE,
        "environment": IGNORE,
        "source": Path(raw["source"]).name,
        "started_at": IGNORE,
        "finished_at": IGNORE,
        "file_identity": _file_identity(raw["file_identity"], raw["findings"]),
        "container": raw["container"],
        "resources": raw["resources"],
        "hashes": raw["hashes"],
        "findings": [_finding(f, headlines) for f in raw["findings"]],
        "signature_hits": raw["signature_hits"],
        "strings_summary": raw["strings_summary"],
        "entropy": _entropy(raw["entropy"], watermark),
        "metadata": raw["metadata"],
        "steganography": raw["steganography"],
        "image_analysis": raw["image_analysis"],
        "indicators": raw["indicators"],
        "risk_assessment": _risk(raw["risk_assessment"]),
        "correlation_notes": raw["correlation_notes"],
        "config": IGNORE,
        "errors": raw["errors"],
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("files", nargs="+", type=Path)
    ap.add_argument("--out", type=Path, default=ROOT / "fixtures" / "expected")
    args = ap.parse_args()

    cfg = default_config()
    headlines = _load_headlines()
    args.out.mkdir(parents=True, exist_ok=True)
    for path in args.files:
        raw = analyze(path, cfg).to_dict()
        doc = to_sigil(raw, headlines, cfg.entropy_high_watermark)
        dest = args.out / f"{path.stem}.json"
        dest.write_text(
            json.dumps(doc, indent=2, ensure_ascii=False, default=str) + "\n",
            encoding="utf-8",
        )
        print(f"wrote {dest.relative_to(ROOT) if dest.is_relative_to(ROOT) else dest}")


if __name__ == "__main__":
    main()
