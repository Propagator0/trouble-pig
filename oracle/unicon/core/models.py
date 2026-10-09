"""Core data models for UNICON.

These dataclasses form the lingua franca of the analysis pipeline. Every
analyzer consumes bytes / parsed structures and emits `Finding` objects,
which are then correlated, risk-scored, and rendered into reports.

Design notes:
    - Findings are immutable-ish: we use frozen=False so analyzers can attach
      follow-up evidence, but `id` is stable so two findings about the same
      phenomenon can be de-duplicated by the correlation stage.
    - Severity and Confidence are enumerated, not free strings, so reports
      can be filtered deterministically. Confidence is intentionally separate
      from severity: a "Critical" finding can have "Low" confidence (a
      heuristic guess) and vice-versa.
    - Evidence is a list of strings/hex/offsets rather than arbitrary blobs;
      this keeps JSON output compact and keeps the analyst reading bytes.
"""

from __future__ import annotations

import enum
import hashlib
import json
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional


# --------------------------------------------------------------------------- #
# Enumerations                                                                #
# --------------------------------------------------------------------------- #

class Severity(enum.IntEnum):
    INFORMATIONAL = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5

    @property
    def label(self) -> str:
        return self.name.title()

    @classmethod
    def from_str(cls, s: str) -> "Severity":
        return cls[s.upper()]


class Confidence(enum.IntEnum):
    NONE = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    VERY_HIGH = 4

    @property
    def label(self) -> str:
        return self.name.replace("_", " ").title()

    @classmethod
    def from_str(cls, s: str) -> "Confidence":
        return cls[s.upper()]


class DetectionLevel(enum.Enum):
    """How strongly an analyzer believes something is present."""
    DETECTED = "detected"
    SUSPICIOUS = "suspicious"
    HEURISTIC = "heuristic"
    NOT_DETECTED = "not_detected"
    UNKNOWN = "unknown"


# --------------------------------------------------------------------------- #
# Findings                                                                    #
# --------------------------------------------------------------------------- #

@dataclass
class Finding:
    """A single forensic observation.

    Fields are deliberately explicit so reports can be filtered/sorted
    deterministically. `evidence` is a list of human-readable strings (or
    hex snippets) — never raw bytes — so JSON stays auditable.
    """

    analyzer: str
    finding_type: str
    description: str
    severity: Severity = Severity.INFORMATIONAL
    confidence: Confidence = Confidence.MEDIUM
    detection: DetectionLevel = DetectionLevel.HEURISTIC
    offset: Optional[int] = None
    length: Optional[int] = None
    resource_index: Optional[int] = None
    evidence: list[str] = field(default_factory=list)
    extracted: Optional[str] = None  # short extracted snippet (truncated)
    recommendation: Optional[str] = None
    tags: list[str] = field(default_factory=list)
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.label
        d["confidence"] = self.confidence.label
        d["detection"] = self.detection.value
        return d


# --------------------------------------------------------------------------- #
# Resources & parsed structures                                               #
# --------------------------------------------------------------------------- #

@dataclass
class ResourceRecord:
    """A resource located inside an icon container (ICO/CUR)."""
    index: int
    kind: str  # "png" | "bmp" | "raw" | "unknown"
    offset: int
    length: int
    width: int = 0
    height: int = 0
    bit_depth: int = 0
    color_count: int = 0
    hotspot_x: int = 0  # CUR only
    hotspot_y: int = 0  # CUR only
    data: bytes = b""
    notes: list[str] = field(default_factory=list)
    hashes: dict[str, str] = field(default_factory=dict)
    perceived_hashes: dict[str, str] = field(default_factory=dict)  # normalized
    entropy: Optional[float] = None

    def to_dict(self, include_data: bool = False) -> dict[str, Any]:
        d = asdict(self)
        if not include_data:
            d.pop("data", None)
        else:
            d["data_b64"] = d.pop("data", b"").hex()
        return d


@dataclass
class MagicHit:
    """A magic-byte signature hit discovered by recursive scanning."""
    name: str
    offset: int
    length: int
    confidence: Confidence
    mime: str = ""
    note: str = ""
    hex_preview: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self) | {"confidence": self.confidence.label}


# --------------------------------------------------------------------------- #
# The report                                                                  #
# --------------------------------------------------------------------------- #

@dataclass
class Report:
    """The full forensic report produced for one input file."""
    source: str
    started_at: str
    finished_at: str
    unicon_version: str
    file_identity: dict[str, Any]
    container: dict[str, Any]
    resources: list[dict[str, Any]]
    hashes: dict[str, str]
    findings: list[dict[str, Any]]
    signature_hits: list[dict[str, Any]]
    strings_summary: dict[str, Any]
    entropy: dict[str, Any]
    metadata: dict[str, Any]
    steganography: dict[str, Any]
    image_analysis: dict[str, Any]
    indicators: dict[str, Any]
    risk_assessment: dict[str, Any]
    correlation_notes: list[str]
    config: dict[str, Any]
    errors: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=False,
                          default=str, ensure_ascii=False)

    @property
    def findings_by_severity(self) -> dict[str, list[dict[str, Any]]]:
        buckets: dict[str, list[dict[str, Any]]] = {}
        for f in self.findings:
            buckets.setdefault(f["severity"], []).append(f)
        return buckets

    @property
    def top_severity(self) -> str:
        order = ["Critical", "High", "Medium", "Low", "Informational"]
        for sev in order:
            if any(f["severity"] == sev for f in self.findings):
                return sev
        return "Informational"


# --------------------------------------------------------------------------- #
# Hashing utilities (shared by several analyzers)                             #
# --------------------------------------------------------------------------- #

_HASH_FUNCS = {
    "md5": hashlib.md5,
    "sha1": hashlib.sha1,
    "sha256": hashlib.sha256,
    "sha512": hashlib.sha512,
}


def compute_hashes(data: bytes, which: Iterable[str] = ("sha256", "sha512", "sha1", "md5")) -> dict[str, str]:
    """Compute the requested set of cryptographic digests for a byte string.

    MD5 and SHA-1 are included for legacy cross-reference (e.g. VirusTotal
    queries, NSRL lookups) and are clearly labelled as cryptographically
    obsolete in reports. They are never used to *assert* authenticity.
    """
    out: dict[str, str] = {}
    for name in which:
        func = _HASH_FUNCS.get(name)
        if func is None:
            continue
        out[name] = func(data).hexdigest()
    return out


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def truncate(value: str, limit: int = 256) -> str:
    if value is None:
        return ""
    if len(value) <= limit:
        return value
    return value[: limit - 3] + "..."
