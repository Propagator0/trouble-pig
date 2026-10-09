"""UNICON command-line interface.

Examples:
    unicon analyze suspicious.ico
    unicon analyze suspicious.ico --html report.html --json report.json
    unicon analyze suspicious.ico --extract ./evidence/
    unicon analyze suspicious.ico --baseline-sha256 <hex>
    unicon compare reference.ico suspicious.ico
    unicon hash suspicious.ico
    unicon scan *.{ico,png}          # batch
    unicon signatures --list
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Optional

import click

from .config import Config, default_config
from .core.pipeline import analyze as run_pipeline
from .core.models import Report, Severity, Confidence
from .report import (render_html, render_json, render_terminal, write_html,
                     write_json, render_many)


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(message="UNICON %(version)s")
def main() -> None:
    """UNICON — Unique Icon / Un-Icon / Unicorn.

    A defense-oriented forensic-analysis instrument for favicon and icon
    (.ico) artifacts. All analysis is static and offline. No network
    access is performed at any point.
    """


# --------------------------------------------------------------------------- #
# analyze                                                                      #
# --------------------------------------------------------------------------- #

@main.command()
@click.argument("path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--html", "html_path", type=click.Path(path_type=Path), default=None,
              help="Write a polished HTML report to this path.")
@click.option("--json", "json_out", type=click.Path(path_type=Path), default=None,
              help="Write a machine-readable JSON report to this path.")
@click.option("--extract", "extract_dir", type=click.Path(path_type=Path), default=None,
              help="Extract embedded resources into this directory.")
@click.option("--config", "config_path", type=click.Path(exists=True, dir_okay=False, path_type=Path),
              default=None, help="YAML configuration file.")
@click.option("--baseline-sha256", default=None, help="Expected SHA-256 for integrity comparison.")
@click.option("--baseline-sha1", default=None, help="Expected SHA-1 (legacy) for comparison.")
@click.option("--ioc-hashes", default=None, type=click.Path(exists=True, dir_okay=False),
              help="File of known-bad hashes (one per line; # comments allowed).")
@click.option("--ioc-strings", default=None, type=click.Path(exists=True, dir_okay=False),
              help="File of known-bad strings (one per line).")
@click.option("--yara-rules", default=None, type=click.Path(exists=True, dir_okay=False),
              help="YARA rules file (requires yara-python).")
@click.option("--slim-json", is_flag=True, help="Drop large arrays from JSON for compactness.")
@click.option("--quiet", is_flag=True, help="Suppress terminal report; useful in CI.")
@click.option("--verbose", is_flag=True, help="Show extra analyzer chatter in terminal report.")
def analyze(path: Path, html_path, json_out, extract_dir, config_path,
             baseline_sha256, baseline_sha1, ioc_hashes, ioc_strings,
             yara_rules, slim_json, quiet, verbose):
    """Analyze a single icon/favicon file."""
    cfg = default_config()
    if config_path:
        cfg = Config.from_yaml(config_path)
    cfg.verbose = verbose
    if extract_dir:
        cfg.extract_dir = str(extract_dir)
    if baseline_sha256 or baseline_sha1:
        cfg.baseline_hashes = {"sha256": baseline_sha256, "sha1": baseline_sha1}
    if ioc_hashes:
        cfg.ioc_hashes_file = ioc_hashes
    if ioc_strings:
        cfg.ioc_strings_file = ioc_strings
    if yara_rules:
        cfg.yara_rules_file = yara_rules

    try:
        report = run_pipeline(path, cfg)
    except Exception as e:
        click.echo(f"unicon: error: {e}", err=True)
        sys.exit(2)

    if not quiet:
        render_terminal(report)

    if json_out:
        write_json(report, json_out, slim=slim_json)
        click.echo(f"[+] JSON report written to {json_out}", err=True)
    if html_path:
        write_html(report, html_path)
        click.echo(f"[+] HTML report written to {html_path}", err=True)

    sev = report.risk_assessment["overall_severity"]
    sys.exit(_exit_code_for(sev))


# --------------------------------------------------------------------------- #
# compare                                                                      #
# --------------------------------------------------------------------------- #

@main.command()
@click.argument("reference", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.argument("suspect", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--html", "html_path", type=click.Path(path_type=Path), default=None)
@click.option("--json", "json_path", type=click.Path(path_type=Path), default=None)
@click.option("--config", "config_path", type=click.Path(exists=True, dir_okay=False, path_type=Path),
              default=None)
def compare(reference: Path, suspect: Path, html_path, json_path, config_path):
    """Compare a reference icon to a suspect icon (byte + perceived hashes)."""
    cfg = default_config()
    if config_path:
        cfg = Config.from_yaml(config_path)

    ref_report = run_pipeline(reference, cfg)
    # Re-run on suspect with reference hashes as baseline
    cfg2 = Config.from_dict(cfg.to_dict())
    cfg2.baseline_hashes = {"sha256": ref_report.hashes.get("sha256", ""),
                            "sha1": ref_report.hashes.get("sha1", "")}
    sus_report = run_pipeline(suspect, cfg2)

    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    console = Console()
    console.print(Panel.fit("[bold magenta]UNICON compare[/bold magenta]"))

    t = Table(title="Hash comparison", show_header=True)
    t.add_column("Algorithm")
    t.add_column("Reference", overflow="fold")
    t.add_column("Suspect", overflow="fold")
    t.add_column("Match?")
    for algo in ("sha256", "sha512", "sha1", "md5"):
        r = ref_report.hashes.get(algo, "—")
        s = sus_report.hashes.get(algo, "—")
        match = "yes" if r == s else "no"
        color = "green" if match == "yes" else "red"
        t.add_row(algo, r, s, f"[{color}]{match}[/{color}]")
    console.print(t)

    # Perceived hash comparison (visually identical, byte-different?)
    console.print(Panel("[bold]Perceived (decoded) comparison[/bold]", title_align="left"))
    pt = Table(title="Perceived hashes per resource", show_header=True)
    pt.add_column("Reference res #")
    pt.add_column("Reference perceived SHA-256")
    pt.add_column("Suspect res #")
    pt.add_column("Suspect perceived SHA-256")
    pt.add_column("Visually identical?")
    ref_seen = {}
    for rec in ref_report.resources:
        ph = rec.get("perceived_hashes", {}).get("sha256")
        if ph:
            ref_seen.setdefault(ph, []).append(rec["index"])
    for rec in sus_report.resources:
        ph = rec.get("perceived_hashes", {}).get("sha256")
        ref_idxs = ref_seen.get(ph, [])
        identical = bool(ref_idxs)
        color = "yellow" if identical else "red"
        pt.add_row(",".join(map(str, ref_idxs)) or "—", ph or "—",
                   str(rec["index"]), ph or "—",
                   f"[{color}]{'yes (byte-diff may exist)' if identical else 'no'}[/{color}]")
    console.print(pt)

    if json_path:
        out = {"reference": json.loads(render_json(ref_report)),
               "suspect": json.loads(render_json(sus_report))}
        Path(json_path).write_text(json.dumps(out, indent=2, default=str), encoding="utf-8")
        click.echo(f"[+] JSON report written to {json_path}", err=True)
    if html_path:
        # Write a small combined HTML
        Path(html_path).write_text(_compare_html(ref_report, sus_report), encoding="utf-8")
        click.echo(f"[+] HTML report written to {html_path}", err=True)


# --------------------------------------------------------------------------- #
# hash                                                                         #
# --------------------------------------------------------------------------- #

@main.command(name="hash")
@click.argument("path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--algo", multiple=True, default=("sha256", "sha512", "sha1", "md5"),
              help="Algorithms to compute (repeatable).")
def hash_cmd(path: Path, algo):
    """Compute and print cryptographic hashes for a file."""
    data = path.read_bytes()
    from .core.models import compute_hashes
    h = compute_hashes(data, which=tuple(algo))
    for a, v in h.items():
        legacy = " (legacy / cross-ref only)" if a in ("md5", "sha1") else ""
        click.echo(f"{a:8s} {v}{legacy}")


# --------------------------------------------------------------------------- #
# scan (batch)                                                                 #
# --------------------------------------------------------------------------- #

@main.command()
@click.argument("paths", nargs=-1, type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--json", "json_path", type=click.Path(path_type=Path), default=None,
              help="Write a JSON array of all reports to this path.")
@click.option("--html-dir", type=click.Path(path_type=Path), default=None,
              help="Write one HTML report per file into this directory.")
@click.option("--config", "config_path", type=click.Path(exists=True, dir_okay=False, path_type=Path),
              default=None)
def scan(paths, json_path, html_dir, config_path):
    """Analyze many files (batch mode)."""
    if not paths:
        click.echo("unicon scan: no paths supplied.", err=True)
        sys.exit(2)
    cfg = default_config()
    if config_path:
        cfg = Config.from_yaml(config_path)
    reports = []
    for p in paths:
        try:
            r = run_pipeline(p, cfg)
            reports.append(r)
            sev = r.risk_assessment["overall_severity"]
            click.echo(f"{p}  ->  {sev}  ({r.risk_assessment['total_findings']} findings)")
        except Exception as e:
            click.echo(f"{p}  ->  ERROR: {e}", err=True)
    if json_path:
        Path(json_path).write_text(render_many(reports), encoding="utf-8")
        click.echo(f"[+] Batch JSON written to {json_path}", err=True)
    if html_dir:
        os.makedirs(html_dir, exist_ok=True)
        for r in reports:
            out = Path(html_dir) / (Path(r.source).stem + ".html")
            write_html(r, out)
        click.echo(f"[+] HTML reports written to {html_dir}/", err=True)


# --------------------------------------------------------------------------- #
# signatures --list                                                            #
# --------------------------------------------------------------------------- #

@main.command(name="signatures")
@click.option("--list", "list_", is_flag=True, help="List all known signatures.")
def signatures_cmd(list_):
    """Inspect the signature database used by recursive scanning."""
    from .analyzers.signatures import SIGNATURES
    if not list_:
        click.echo("Use --list to enumerate signatures.")
        return
    for s in SIGNATURES:
        click.echo(f"{s.name:30s} {s.mime:35s} prefix={s.prefix.hex(' ')!r:25s} conf={s.confidence.label}")


def _exit_code_for(sev_label: str) -> int:
    # 0 = informational/low (analyst review); 1 = medium+ (CI signal)
    # 2 = critical (treat as incident candidate)
    return {"Informational": 0, "Low": 0, "Medium": 1, "High": 1, "Critical": 2}.get(sev_label, 0)


def _compare_html(ref: Report, sus: Report) -> str:
    # Minimal combined HTML for compare output.
    import html as h
    parts = ["<!doctype html><html><head><meta charset='utf-8'>",
             "<title>UNICON compare</title>",
             "<style>body{font-family:system-ui;background:#0d1117;color:#c9d1d9;padding:20px}"
             "table{border-collapse:collapse;width:100%}td,th{border:1px solid #30363d;padding:6px 8px}"
             "th{background:#1c2230}.ok{color:#3fb950}.bad{color:#f85149}</style>",
             "</head><body>"]
    parts.append("<h1>UNICON compare</h1>")
    parts.append(f"<p>Reference: <code>{h.escape(ref.source)}</code> vs "
                 f"Suspect: <code>{h.escape(sus.source)}</code></p>")
    parts.append("<table><tr><th>Algorithm</th><th>Reference</th><th>Suspect</th><th>Match?</th></tr>")
    for algo in ("sha256", "sha512", "sha1", "md5"):
        r = ref.hashes.get(algo, "—")
        s = sus.hashes.get(algo, "—")
        match = r == s
        cls = "ok" if match else "bad"
        parts.append(f"<tr><td>{algo}</td><td><code>{h.escape(r)}</code></td>"
                     f"<td><code>{h.escape(s)}</code></td>"
                     f"<td class='{cls}'>{'yes' if match else 'no'}</td></tr>")
    parts.append("</table>")
    parts.append("<h2>Reference report (JSON)</h2><pre>")
    parts.append(h.escape(render_json(ref)))
    parts.append("</pre><h2>Suspect report (JSON)</h2><pre>")
    parts.append(h.escape(render_json(sus)))
    parts.append("</pre></body></html>")
    return "\n".join(parts)


if __name__ == "__main__":
    main()
