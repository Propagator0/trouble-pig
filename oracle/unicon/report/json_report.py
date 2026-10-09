"""JSON report renderer.

The Report dataclass already exposes a deterministic `to_json()` method.
This module wraps it with optional post-processing:
  - Strip very large embedded data (e.g. entropy map beyond cap) for size
  - Ensure stable key ordering
  - Optionally merge multiple reports into a single JSON array (for batch)
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable

from ..core.models import Report


def render(report: Report, slim: bool = False, indent: int = 2) -> str:
    """Return the JSON representation of a single report.

    `slim` drops large entropy-map arrays to keep reports compact.
    """
    data = report.to_dict()
    if slim and "entropy" in data and isinstance(data["entropy"], dict):
        data["entropy"]["map_points"] = []
    return json.dumps(data, indent=indent, sort_keys=False, default=str,
                      ensure_ascii=False)


def render_many(reports: Iterable[Report], slim: bool = False, indent: int = 2) -> str:
    out = [json.loads(render(r, slim=slim, indent=indent)) for r in reports]
    return json.dumps(out, indent=indent, sort_keys=False, default=str,
                      ensure_ascii=False)


def write(report: Report, path: str | Path, slim: bool = False, indent: int = 2) -> None:
    Path(path).write_text(render(report, slim=slim, indent=indent), encoding="utf-8")
