"""UNICON — Unique Icon / Un-Icon / Unicorn.

A defense-oriented forensic-analysis instrument for favicon and icon (.ico)
artifacts. UNICON does not execute anything extracted from a target file;
analysis is strictly static.

Public surface:
    - `unicon.__version__` — semantic version string
    - `unicon.analyze(path, ...)` — programmatic entry point (returns a Report)
    - `unicon.cli.main` — CLI entry point (console script)
"""

from __future__ import annotations

__version__ = "0.1.0"
__all__ = ["__version__", "analyze", "Report", "Finding"]

# Lazy import helpers to keep `import unicon` cheap.
def analyze(*args, **kwargs):  # type: ignore[no-redef]
    from .core.pipeline import analyze as _analyze
    return _analyze(*args, **kwargs)


def Report(*args, **kwargs):  # type: ignore[no-redef]
    from .core.models import Report as _Report
    return _Report(*args, **kwargs)


def Finding(*args, **kwargs):  # type: ignore[no-redef]
    from .core.models import Finding as _Finding
    return _Finding(*args, **kwargs)
