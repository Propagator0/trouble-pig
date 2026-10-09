#!/usr/bin/env python3
"""Run oracle over fixtures/corpus/ → fixtures/expected/"""
import sys
from pathlib import Path
ROOT = Path(__file__).parent.parent.parent
sys.path.insert(0, str(ROOT / "oracle"))
from unicon.core.pipeline import analyze
from unicon.report.json_report import render_json
out_dir = ROOT / "fixtures" / "expected"
out_dir.mkdir(exist_ok=True)
for f in sorted((ROOT / "fixtures" / "corpus").glob("*.ico")):
    print(f"  {f.name} ...", end=" ", flush=True)
    try:
        (out_dir / (f.stem + ".json")).write_text(render_json(analyze(f), indent=2))
        print("ok")
    except Exception as e:
        print(f"ERROR: {e}")
