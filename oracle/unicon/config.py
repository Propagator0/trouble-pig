"""UNICON configuration.

Two layers of configuration:

1. A `Config` dataclass that the pipeline reads at run time. It controls
   which analyzers run, hash algorithms, string thresholds, signature
   lists, etc. Sensible forensic defaults are baked in so the tool is
   useful with zero configuration.

2. A YAML configuration file (`unicon.yaml`) that analysts can pass with
   `--config` to override defaults, register IOC lists, or enable YARA
   rules. Unknown keys are ignored (forward-compat), but a warning is
   raised for unknown *analyzer* names so typos don't silently disable
   detection.

No network access is ever performed by UNICON itself, regardless of
config. "Reputation hooks" are an offline, analyst-provided concept.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional


@dataclass
class Config:
    # General
    verbose: bool = False
    extract_dir: Optional[str] = None
    baseline_hashes: dict[str, str] = field(default_factory=dict)  # path -> sha256

    # Hashes
    hash_algorithms: tuple[str, ...] = ("sha256", "sha512", "sha1", "md5")

    # Strings
    min_string_length: int = 4
    max_strings_reported: int = 500
    string_entropy_threshold: float = 4.5  # bits/char threshold for "high entropy"

    # Entropy
    entropy_window: int = 256  # bytes per window for entropy map

    # Steganography
    lsb_lookahead: int = 2048  # bytes inspected for LSB channel sampling
    lsb_high_watermark: float = 0.49  # |mean_lsb - 0.5| below this => suspicious uniformity
    entropy_high_watermark: float = 7.5  # bits/byte above which we flag

    # Embedded content / signatures
    scan_trailing_data: bool = True
    max_file_bytes: int = 64 * 1024 * 1024  # 64 MiB safety cap
    magic_scan_step: int = 1                # brute scan every byte (slow but thorough)

    # Indicators (offline only)
    ioc_hashes_file: Optional[str] = None    # file with one hash per line (# comments ok)
    ioc_strings_file: Optional[str] = None
    yara_rules_file: Optional[str] = None

    # Report
    risk_weights: dict[str, int] = field(default_factory=lambda: {
        "Informational": 1,
        "Low": 4,
        "Medium": 9,
        "High": 20,
        "Critical": 50,
    })

    def to_dict(self) -> dict[str, Any]:
        from dataclasses import asdict
        return asdict(self)

    @classmethod
    def from_yaml(cls, path: str | Path) -> "Config":
        import yaml
        with open(path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Config":
        known = {f.name for f in cls.__dataclass_fields__.values()}
        cfg = cls()
        for k, v in data.items():
            if k in known:
                setattr(cfg, k, v)
            # silently ignore unknown keys for forward-compat
        return cfg


def default_config() -> Config:
    return Config()


def resolve_path(p: Optional[str]) -> Optional[Path]:
    if p is None:
        return None
    return Path(p).expanduser().resolve()
