"""Terminal report renderer using `rich`.

Designed to remain useful over SSH and in CI logs. Uses Rich panels,
tables, and trees. Falls back to a compact plain-text dump if Rich is
unavailable (it's a hard dependency, but we defend against partial
installs).
"""

from __future__ import annotations

import sys
from typing import Any

from ..core.models import Report

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    from rich.tree import Tree
    from rich import box
except Exception:  # pragma: no cover
    Console = None  # type: ignore


SEVERITY_STYLE = {
    "Critical": "bold white on red",
    "High": "bold red",
    "Medium": "bold yellow",
    "Low": "cyan",
    "Informational": "dim",
}

CONFIDENCE_STYLE = {
    "Very High": "bold green",
    "High": "green",
    "Medium": "yellow",
    "Low": "dim red",
    "None": "dim",
}


def render(report: Report, console: Console | None = None) -> None:
    if Console is None:
        print(report.to_json())
        return
    console = console or Console()

    # Header
    title = Text("UNICON", style="bold magenta")
    title.append(" — Unique Icon / Un-Icon / Unicorn", style="magenta")
    title.append(f"  v{report.unicon_version}", style="dim")
    console.print()
    console.print(title, justify="center")
    console.print()

    # Executive summary
    risk = report.risk_assessment
    summary_text = (
        f"[bold]Overall severity:[/bold] [{SEVERITY_STYLE.get(risk['overall_severity'], 'white')}]{risk['overall_severity']}[/]\n"
        f"[bold]Weighted score:[/bold] {risk['weighted_score']}  "
        f"[bold]Confidence-weighted:[/bold] {risk['confidence_weighted_score']}\n"
        f"[bold]Findings:[/bold] {risk['total_findings']} "
        f"(Critical {risk['findings_by_severity'].get('Critical', 0)}, "
        f"High {risk['findings_by_severity'].get('High', 0)}, "
        f"Medium {risk['findings_by_severity'].get('Medium', 0)}, "
        f"Low {risk['findings_by_severity'].get('Low', 0)}, "
        f"Info {risk['findings_by_severity'].get('Informational', 0)})\n\n"
        f"{risk['narrative']}"
    )
    console.print(Panel(summary_text, title="[bold]Executive Summary[/bold]",
                        border_style="magenta", expand=False))

    # File identity
    ident = report.file_identity
    id_table = Table(title="File Identity", box=box.ROUNDED, show_header=False,
                     expand=True)
    id_table.add_column("Field", style="bold cyan", no_wrap=True)
    id_table.add_column("Value")
    id_table.add_row("Path", ident.get("path", ""))
    id_table.add_row("Size", f"{ident.get('size', 0)} bytes ({ident.get('size_human', '')})")
    id_table.add_row("Extension", ident.get("extension", ""))
    id_table.add_row("Detected type", ident.get("detected_type", ""))
    id_table.add_row("MIME (extension)", ident.get("mime_by_extension", ""))
    id_table.add_row("MIME (detected)", ident.get("mime_detected", ""))
    id_table.add_row("Magic bytes", ident.get("magic_hex", ""))
    id_table.add_row("Is ICO container", str(ident.get("is_ico_container", False)))
    id_table.add_row("Modified", ident.get("mtime", ""))
    id_table.add_row("Duration", f"{ident.get('duration_ms', 0)} ms")
    console.print(id_table)

    # Hashes
    h_table = Table(title="Hashes", box=box.ROUNDED, show_header=True)
    h_table.add_column("Algorithm", style="bold")
    h_table.add_column("Digest", overflow="fold")
    for algo, val in report.hashes.items():
        h_table.add_row(algo, val)
    console.print(h_table)

    # Container
    if report.container.get("detected"):
        c = report.container
        c_table = Table(title="Container Structure", box=box.ROUNDED,
                       show_header=False)
        c_table.add_column("Field", style="bold cyan")
        c_table.add_column("Value")
        c_table.add_row("Kind", c.get("kind", ""))
        c_table.add_row("Header", str(c.get("header", {})))
        c_table.add_row("Resources", str(len(report.resources)))
        c_table.add_row("Trailing bytes", str(c.get("trailing_bytes", 0)))
        c_table.add_row("Truncated", str(c.get("truncated", False)))
        c_table.add_row("Gaps", str(len(c.get("gaps", []))))
        c_table.add_row("Overlaps", str(len(c.get("overlaps", []))))
        console.print(c_table)

        # Resource inventory
        r_table = Table(title="Embedded Resources", box=box.ROUNDED)
        r_table.add_column("#", style="bold")
        r_table.add_column("Kind")
        r_table.add_column("Offset")
        r_table.add_column("Length")
        r_table.add_column("Dims")
        r_table.add_column("Depth")
        r_table.add_column("Entropy")
        for r in report.resources:
            r_table.add_row(
                str(r["index"]), r["kind"], f"0x{r['offset']:X}",
                f"0x{r['length']:X}", f"{r['width']}x{r['height']}",
                str(r["bit_depth"]),
                f"{(r.get('entropy') or 0):.3f}" if r.get("entropy") is not None else "-",
            )
        console.print(r_table)

        if c.get("anomalies"):
            console.print(Panel(
                "\n".join(f"• {a}" for a in c["anomalies"]),
                title="[bold yellow]Container Anomalies[/bold yellow]",
                border_style="yellow", expand=False))

    # Signature hits
    if report.signature_hits:
        s_table = Table(title="Signature Hits (recursive scan)", box=box.ROUNDED)
        s_table.add_column("Offset", style="bold")
        s_table.add_column("Signature")
        s_table.add_column("Confidence")
        s_table.add_column("Note")
        for h in report.signature_hits:
            s_table.add_row(f"0x{h['offset']:X}", h["name"], h["confidence"], h["note"])
        console.print(s_table)

    # Strings summary
    ss = report.strings_summary.get("by_category", {})
    if ss:
        st_table = Table(title="Strings by Category", box=box.ROUNDED)
        st_table.add_column("Category", style="bold")
        st_table.add_column("Count")
        for cat, n in sorted(ss.items(), key=lambda kv: -kv[1]):
            st_table.add_row(cat, str(n))
        console.print(st_table)

    # Entropy
    ent = report.entropy
    console.print(Panel(
        f"File entropy: [bold]{ent.get('file_entropy', 0)}[/] bits/byte\n"
        f"Mean window entropy: {ent.get('mean_window_entropy', 0)}\n"
        f"Peak window entropy: {ent.get('peak_window_entropy', 0)}\n"
        f"Hotspots: {ent.get('hotspot_count', 0)}\n"
        f"Trailing entropy: {ent.get('trailing_entropy', 'n/a')}",
        title="[bold cyan]Entropy[/bold cyan]",
        border_style="cyan", expand=False))

    # Findings tree
    tree = Tree(f"[bold]Findings ({len(report.findings)})[/bold]")
    by_analyzer: dict[str, list[dict]] = {}
    for f in report.findings:
        by_analyzer.setdefault(f["analyzer"], []).append(f)
    for analyzer, items in sorted(by_analyzer.items()):
        branch = tree.add(f"[bold magenta]{analyzer}[/bold magenta] ({len(items)})")
        for f in items:
            sev = f["severity"]
            style = SEVERITY_STYLE.get(sev, "white")
            branch.add(
                f"[{style}]{sev}[/{style}] "
                f"[dim]{f['finding_type']}[/dim] "
                f"— {f['description'][:120]}"
            )
    console.print(tree)

    # Correlation notes
    if report.correlation_notes:
        console.print(Panel(
            "\n".join(report.correlation_notes),
            title="[bold yellow]Correlation[/bold yellow]",
            border_style="yellow", expand=False))

    # Errors
    if report.errors:
        console.print(Panel(
            "\n".join(report.errors),
            title="[bold red]Errors[/bold red]",
            border_style="red", expand=False))
