"""Self-contained HTML report renderer.

Produces a single .html file with embedded CSS and a small vanilla-JS
filter/search layer. No external resources, no CDN, no fonts — the
report is fully portable and viewable offline (important for forensics:
you do NOT want a forensic report leaking file names to a CDN).

Color palette is deliberately NOT indigo/blue (see house style): we use
a forensic amber/slate/red/green scheme. Light + dark variants driven by
`prefers-color-scheme` so the report looks good on a projector or in a
dark SOC.
"""

from __future__ import annotations

import html
import json
import os
import tempfile
from pathlib import Path
from typing import Any

from ..core.models import Report


SEVERITY_CLASS = {
    "Critical": "sev-critical",
    "High": "sev-high",
    "Medium": "sev-medium",
    "Low": "sev-low",
    "Informational": "sev-info",
}


_CSS = """
:root{
  --bg:#0d1117; --panel:#161b22; --panel2:#1c2230; --border:#30363d;
  --text:#c9d1d9; --muted:#8b949e; --accent:#f0a020; --accent2:#3fb950;
  --danger:#f85149; --warn:#d29922; --ok:#3fb950; --info:#58a6ff;
  --sev-critical:#f85149; --sev-high:#ff7b72; --sev-medium:#d29922;
  --sev-low:#58a6ff; --sev-info:#8b949e;
  --mono:'SFMono-Regular','JetBrains Mono',Consolas,'Liberation Mono',monospace;
}
@media (prefers-color-scheme: light){
  :root{
    --bg:#f6f8fa; --panel:#ffffff; --panel2:#f0f3f7; --border:#d0d7de;
    --text:#1f2328; --muted:#656d76; --accent:#bf8700; --accent2:#1a7f37;
    --danger:#cf222e; --warn:#9a6700; --ok:#1a7f37; --info:#0969da;
  }
}
*{box-sizing:border-box}
html,body{margin:0;padding:0;background:var(--bg);color:var(--text);
  font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;
  line-height:1.55;font-size:15px;min-height:100%}
html{height:100%}
body{display:flex;flex-direction:column;min-height:100vh}
main{flex:1 0 auto;width:100%}
a{color:var(--accent);text-decoration:none}
code,pre,.mono{font-family:var(--mono);font-size:0.88em}
header.hero{padding:32px 28px 20px;border-bottom:1px solid var(--border);
  background:linear-gradient(180deg,var(--panel2),var(--bg))}
header.hero h1{margin:0;font-size:1.9rem;letter-spacing:-0.5px;color:var(--accent)}
header.hero .sub{color:var(--muted);margin-top:4px;font-size:0.95rem}
header.hero .meta{margin-top:14px;display:flex;flex-wrap:wrap;gap:10px}
header.hero .chip{padding:4px 10px;border:1px solid var(--border);border-radius:999px;
  font-size:0.82rem;color:var(--muted);background:var(--panel)}
.sev-badge{display:inline-block;padding:6px 14px;border-radius:6px;font-weight:700;
  font-size:0.95rem;letter-spacing:0.5px;text-transform:uppercase}
.sev-Critical{background:var(--sev-critical);color:#fff}
.sev-High{background:var(--sev-high);color:#fff}
.sev-Medium{background:var(--sev-medium);color:#1a1a1a}
.sev-Low{background:var(--sev-low);color:#fff}
.sev-Informational{background:var(--sev-info);color:#fff}
.container{max-width:1200px;margin:0 auto;padding:24px 28px 80px}
nav.toc{position:sticky;top:0;z-index:5;background:var(--bg);
  border-bottom:1px solid var(--border);padding:10px 28px;margin:0 -28px 18px;
  display:flex;flex-wrap:wrap;gap:6px;backdrop-filter:saturate(140%) blur(6px)}
nav.toc a{padding:4px 10px;border:1px solid var(--border);border-radius:6px;
  font-size:0.82rem;color:var(--muted)}
nav.toc a:hover{color:var(--accent);border-color:var(--accent)}
section.card{background:var(--panel);border:1px solid var(--border);
  border-radius:10px;margin-bottom:18px;overflow:hidden}
section.card>summary{list-style:none;cursor:pointer;padding:14px 18px;
  font-weight:600;font-size:1.05rem;display:flex;align-items:center;gap:10px;
  background:var(--panel2)}
section.card>summary::-webkit-details-marker{display:none}
section.card>summary::before{content:"\\25B6";color:var(--muted);font-size:0.7rem;
  transition:transform .15s ease}
section.card[open]>summary::before{transform:rotate(90deg)}
section.card .body{padding:14px 18px 18px}
.grid{display:grid;gap:14px}
.grid.cols-2{grid-template-columns:1fr 1fr}
.grid.cols-3{grid-template-columns:repeat(3,1fr)}
@media (max-width:760px){.grid.cols-2,.grid.cols-3{grid-template-columns:1fr}}
.kv{display:grid;grid-template-columns:160px 1fr;gap:6px 14px;font-size:0.9rem}
.kv .k{color:var(--muted)}
.kv .v{word-break:break-word}
table.tbl{width:100%;border-collapse:collapse;font-size:0.86rem}
table.tbl th,table.tbl td{padding:8px 10px;border-bottom:1px solid var(--border);
  text-align:left;vertical-align:top}
table.tbl th{color:var(--muted);font-weight:600;font-size:0.78rem;
  text-transform:uppercase;letter-spacing:0.5px;background:var(--panel2)}
table.tbl tr:hover{background:var(--panel2)}
.hash{font-family:var(--mono);font-size:0.78rem;word-break:break-all;color:var(--text)}
.bar{height:6px;background:var(--panel2);border-radius:3px;overflow:hidden}
.bar>span{display:block;height:100%;background:linear-gradient(90deg,var(--accent),var(--accent2))}
.findings-controls{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:10px}
.findings-controls input[type=search]{flex:1;min-width:200px;padding:8px 10px;
  background:var(--bg);border:1px solid var(--border);border-radius:6px;color:var(--text)}
.findings-controls select,.findings-controls button{padding:7px 10px;
  background:var(--panel2);border:1px solid var(--border);border-radius:6px;color:var(--text)}
.finding{border-left:4px solid var(--border);padding:10px 14px;margin:8px 0;
  background:var(--panel2);border-radius:0 6px 6px 0}
.finding.sev-Critical{border-left-color:var(--sev-critical)}
.finding.sev-High{border-left-color:var(--sev-high)}
.finding.sev-Medium{border-left-color:var(--sev-medium)}
.finding.sev-Low{border-left-color:var(--sev-low)}
.finding.sev-Informational{border-left-color:var(--sev-info)}
.finding .head{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:4px}
.finding .head .badge{font-size:0.72rem;padding:2px 8px;border-radius:4px;
  font-weight:700;text-transform:uppercase;letter-spacing:0.5px}
.finding .head .badge.sev-Critical{background:var(--sev-critical);color:#fff}
.finding .head .badge.sev-High{background:var(--sev-high);color:#fff}
.finding .head .badge.sev-Medium{background:var(--sev-medium);color:#1a1a1a}
.finding .head .badge.sev-Low{background:var(--sev-low);color:#fff}
.finding .head .badge.sev-Informational{background:var(--sev-info);color:#fff}
.finding .desc{margin:4px 0}
.finding .ev{font-family:var(--mono);font-size:0.78rem;color:var(--muted);
  white-space:pre-wrap;word-break:break-word;margin-top:6px;
  padding:8px;background:var(--bg);border:1px solid var(--border);border-radius:4px}
.finding .rec{margin-top:6px;color:var(--accent);font-size:0.85rem}
.resource-card{background:var(--panel2);border:1px solid var(--border);
  border-radius:8px;padding:12px;margin-bottom:10px}
.resource-card h4{margin:0 0 6px;font-size:0.95rem;color:var(--accent)}
.preview{display:inline-block;width:48px;height:48px;vertical-align:middle;
  border:1px solid var(--border);border-radius:4px;background:var(--bg)}
.note{color:var(--muted);font-style:italic}
.correlation-note{padding:8px 12px;border-left:3px solid var(--accent);
  background:var(--panel2);margin:6px 0;border-radius:0 4px 4px 0;font-size:0.88rem}
footer{margin-top:40px;padding:18px 28px;border-top:1px solid var(--border);
  text-align:center;color:var(--muted);font-size:0.82rem;background:var(--panel)}
.kbd{font-family:var(--mono);font-size:0.75rem;padding:1px 5px;
  border:1px solid var(--border);border-radius:3px;background:var(--panel2)}
.tag{display:inline-block;padding:1px 6px;margin:1px;border-radius:3px;
  font-size:0.7rem;background:var(--panel2);border:1px solid var(--border);color:var(--muted)}
.muted{color:var(--muted)}
.danger{color:var(--danger)}
.ok{color:var(--ok)}
"""

_JS = """
function filterFindings(){
  const q = document.getElementById('f-search').value.toLowerCase();
  const sev = document.getElementById('f-sev').value;
  const az = document.getElementById('f-az').value;
  const rows = document.querySelectorAll('div.finding');
  let visible = 0;
  rows.forEach(r=>{
    const text = (r.textContent||'').toLowerCase();
    const rs = r.getAttribute('data-sev');
    const ra = r.getAttribute('data-analyzer');
    let show = true;
    if(q && !text.includes(q)) show=false;
    if(sev && sev!=='all' && rs!==sev) show=false;
    if(az && az!=='all' && ra!==az) show=false;
    r.style.display = show?'block':'none';
    if(show) visible++;
  });
  document.getElementById('f-count').textContent = visible+' / '+rows.length+' shown';
}
document.addEventListener('DOMContentLoaded',()=>{
  const s=document.getElementById('f-search'); if(s) s.addEventListener('input',filterFindings);
  const sv=document.getElementById('f-sev'); if(sv) sv.addEventListener('change',filterFindings);
  const az=document.getElementById('f-az'); if(az) az.addEventListener('change',filterFindings);
  filterFindings();
});
"""


def render(report: Report) -> str:
    """Return the full HTML document string for the report."""
    return _build(report)


def write(report: Report, path: str | Path) -> None:
    Path(path).write_text(render(report), encoding="utf-8")


def _build(r: Report) -> str:
    risk = r.risk_assessment
    sev = risk["overall_severity"]
    parts: list[str] = []
    parts.append("<!doctype html><html lang='en'><head><meta charset='utf-8'>")
    parts.append("<meta name='viewport' content='width=device-width, initial-scale=1'>")
    parts.append(f"<title>UNICON report — {html.escape(r.source)}</title>")
    parts.append(f"<style>{_CSS}</style>")
    parts.append("</head><body>")
    parts.append("<main>")

    # Hero
    parts.append("<header class='hero'>")
    parts.append("<h1>UNICON</h1>")
    parts.append("<div class='sub'>Unique Icon / Un-Icon / Unicorn — forensic icon analyzer</div>")
    parts.append("<div class='meta'>")
    parts.append(f"<span class='chip'>File: <code>{html.escape(r.source)}</code></span>")
    parts.append(f"<span class='chip'>Analyzed: {html.escape(r.started_at)}</span>")
    parts.append(f"<span class='chip'>Duration: {r.file_identity.get('duration_ms', 0)} ms</span>")
    parts.append(f"<span class='chip'>v{html.escape(r.unicon_version)}</span>")
    parts.append(f"<span class='sev-badge sev-{sev}'>{html.escape(sev)}</span>")
    parts.append("</div>")
    parts.append("</header>")

    # TOC
    parts.append("<nav class='toc'>")
    for anchor, label in [
        ("summary", "Summary"), ("identity", "Identity"), ("hashes", "Hashes"),
        ("container", "Container"), ("resources", "Resources"),
        ("signatures", "Signatures"), ("strings", "Strings"),
        ("entropy", "Entropy"), ("steganography", "Steganography"),
        ("metadata", "Metadata"), ("image", "Image"), ("indicators", "Indicators"),
        ("findings", "Findings"), ("correlation", "Correlation"),
        ("config", "Config"),
    ]:
        parts.append(f"<a href='#{anchor}'>{label}</a>")
    parts.append("</nav>")

    parts.append("<div class='container'>")

    # Executive Summary
    parts.append(f"<section class='card' id='summary'><summary>Executive Summary</summary><div class='body'>")
    parts.append(f"<p class='mono'>{html.escape(risk['narrative'])}</p>")
    parts.append("<div class='grid cols-3'>")
    parts.append(_stat_card("Weighted score", risk["weighted_score"]))
    parts.append(_stat_card("Confidence-weighted", risk["confidence_weighted_score"]))
    parts.append(_stat_card("Total findings", risk["total_findings"]))
    parts.append("</div>")
    # Severity bar
    by_sev = risk["findings_by_severity"]
    total = max(1, sum(by_sev.values()))
    parts.append("<div style='margin-top:12px'><strong>Severity distribution</strong>")
    parts.append("<div style='display:flex;height:18px;border-radius:4px;overflow:hidden;margin-top:6px;border:1px solid var(--border)'>")
    for sname in ["Critical", "High", "Medium", "Low", "Informational"]:
        n = by_sev.get(sname, 0)
        if n == 0:
            continue
        pct = n * 100 / total
        parts.append(f"<div class='sev-{sname}' style='width:{pct:.1f}%' title='{sname}: {n}'>"
                     f"</div>")
    parts.append("</div>")
    parts.append("<div style='font-size:0.78rem;color:var(--muted);margin-top:4px'>"
                 + " · ".join(f"{sname}: {by_sev.get(sname, 0)}" for sname in
                              ["Critical", "High", "Medium", "Low", "Informational"])
                 + "</div></div>")
    parts.append("</div></section>")

    # Identity
    ident = r.file_identity
    parts.append("<section class='card' id='identity'><summary>File Identity</summary><div class='body'>")
    parts.append("<div class='kv'>")
    for k, v in [
        ("Path", ident.get("path", "")),
        ("Name", ident.get("name", "")),
        ("Size", f"{ident.get('size', 0)} bytes ({ident.get('size_human', '')})"),
        ("Extension", ident.get("extension", "")),
        ("Detected type", ident.get("detected_type", "")),
        ("MIME by extension", ident.get("mime_by_extension", "")),
        ("MIME detected", ident.get("mime_detected", "")),
        ("Magic bytes (hex)", f"<code>{html.escape(ident.get('magic_hex', ''))}</code>"),
        ("Is ICO container", str(ident.get("is_ico_container", False))),
        ("Modified", ident.get("mtime", "")),
    ]:
        parts.append(f"<div class='k'>{html.escape(k)}</div><div class='v'>{v if isinstance(v,str) and '<code>' in v else html.escape(str(v))}</div>")
    parts.append("</div></div></section>")

    # Hashes
    parts.append("<section class='card' id='hashes'><summary>Hashes</summary><div class='body'>")
    parts.append("<table class='tbl'><tr><th>Algorithm</th><th>Digest</th></tr>")
    for algo, val in r.hashes.items():
        legacy = algo in ("md5", "sha1")
        note = " <span class='tag'>legacy / cryptographically obsolete — cross-ref only</span>" if legacy else ""
        parts.append(f"<tr><td><strong>{html.escape(algo)}</strong>{note}</td>"
                     f"<td><code class='hash'>{html.escape(val)}</code></td></tr>")
    parts.append("</table>")
    if r.resources:
        parts.append("<h4>Per-resource hashes</h4>")
        parts.append("<table class='tbl'><tr><th>#</th><th>Kind</th><th>SHA-256 (bytes)</th>"
                     "<th>SHA-256 (perceived)</th></tr>")
        for rec in r.resources:
            byte_h = rec.get("hashes", {}).get("sha256", "—")
            perc_h = rec.get("perceived_hashes", {}).get("sha256", "—")
            parts.append(f"<tr><td>{rec['index']}</td><td>{html.escape(rec['kind'])}</td>"
                         f"<td><code class='hash'>{html.escape(byte_h)}</code></td>"
                         f"<td><code class='hash'>{html.escape(perc_h)}</code></td></tr>")
        parts.append("</table>")
    parts.append("</div></section>")

    # Container
    parts.append("<section class='card' id='container'><summary>Container Structure</summary><div class='body'>")
    if not r.container.get("detected"):
        parts.append("<p class='note'>Not an ICO/CUR container. The file was still analyzed as a "
                     "raw binary blob.</p>")
    else:
        c = r.container
        parts.append("<div class='kv'>")
        for k, v in [
            ("Kind", c.get("kind", "")),
            ("Header", str(c.get("header", {}))),
            ("Resources", str(len(r.resources))),
            ("Trailing bytes", str(c.get("trailing_bytes", 0))),
            ("Truncated", str(c.get("truncated", False))),
            ("Gaps", str(len(c.get("gaps", [])))),
            ("Overlaps", str(len(c.get("overlaps", [])))),
        ]:
            parts.append(f"<div class='k'>{html.escape(k)}</div><div class='v'>{html.escape(str(v))}</div>")
        parts.append("</div>")
        if c.get("anomalies"):
            parts.append("<h4>Container anomalies</h4>")
            for a in c["anomalies"]:
                parts.append(f"<div class='correlation-note'>{html.escape(a)}</div>")
    parts.append("</div></section>")

    # Resources
    if r.resources:
        parts.append("<section class='card' id='resources'><summary>Embedded Resources</summary><div class='body'>")
        for rec in r.resources:
            parts.append("<div class='resource-card'>")
            parts.append(f"<h4>Resource #{rec['index']} — {html.escape(rec['kind'])}</h4>")
            parts.append("<div class='kv'>")
            for k, v in [
                ("Offset", f"0x{rec['offset']:X}"),
                ("Length", f"0x{rec['length']:X} ({rec['length']} bytes)"),
                ("Declared dims", f"{rec['width']}x{rec['height']}"),
                ("Bit depth", rec.get("bit_depth", 0)),
                ("Color count", rec.get("color_count", 0)),
                ("Entropy", f"{rec['entropy']:.4f}" if rec.get("entropy") is not None else "—"),
            ]:
                parts.append(f"<div class='k'>{html.escape(k)}</div><div class='v'>{html.escape(str(v))}</div>")
            parts.append("</div></div>")
        parts.append("</div></section>")

    # Signatures
    parts.append("<section class='card' id='signatures'><summary>Recursive Signature Scan</summary><div class='body'>")
    if r.signature_hits:
        parts.append("<table class='tbl'><tr><th>Offset</th><th>Signature</th>"
                     "<th>Confidence</th><th>MIME</th><th>Note</th></tr>")
        for h in r.signature_hits:
            cls = "ok" if h["offset"] == 0 else "danger"
            parts.append(f"<tr><td class='mono'>0x{h['offset']:X}</td>"
                         f"<td><strong>{html.escape(h['name'])}</strong></td>"
                         f"<td>{html.escape(h['confidence'])}</td>"
                         f"<td class='mono'>{html.escape(h['mime'])}</td>"
                         f"<td>{html.escape(h['note'])}</td></tr>")
        parts.append("</table>")
    else:
        parts.append("<p class='note'>No embedded signatures found beyond the file's own magic.</p>")
    parts.append("</div></section>")

    # Strings
    parts.append("<section class='card' id='strings'><summary>String Analysis</summary><div class='body'>")
    ss = r.strings_summary
    parts.append(f"<p>Total strings: <strong>{ss.get('total_strings', 0)}</strong> "
                 f"(ASCII {ss.get('ascii_strings', 0)}, UTF-16LE {ss.get('utf16le_strings', 0)})</p>")
    by_cat = ss.get("by_category", {})
    if by_cat:
        parts.append("<table class='tbl'><tr><th>Category</th><th>Count</th><th>Samples</th></tr>")
        for cat, n in sorted(by_cat.items(), key=lambda kv: -kv[1]):
            samples = ss.get("samples", {}).get(cat, [])[:5]
            sample_html = "<br>".join(
                f"<span class='mono'>{html.escape(s['text'][:80])}</span> @0x{s['offset']:X}"
                for s in samples
            )
            parts.append(f"<tr><td><strong>{html.escape(cat)}</strong></td><td>{n}</td>"
                         f"<td>{sample_html}</td></tr>")
        parts.append("</table>")
    parts.append("</div></section>")

    # Entropy
    parts.append("<section class='card' id='entropy'><summary>Entropy Analysis</summary><div class='body'>")
    e = r.entropy
    parts.append("<div class='grid cols-3'>")
    parts.append(_stat_card("File entropy", e.get("file_entropy", 0)))
    parts.append(_stat_card("Mean window", e.get("mean_window_entropy", 0)))
    parts.append(_stat_card("Peak window", e.get("peak_window_entropy", 0)))
    parts.append(_stat_card("Window size", e.get("window_size", 0)))
    parts.append(_stat_card("Hotspots", e.get("hotspot_count", 0)))
    parts.append(_stat_card("Trailing entropy", e.get("trailing_entropy") or "—"))
    parts.append("</div>")
    if e.get("per_resource"):
        parts.append("<h4>Per-resource entropy</h4>")
        parts.append("<table class='tbl'><tr><th>#</th><th>Kind</th><th>Entropy</th></tr>")
        for pr in e["per_resource"]:
            parts.append(f"<tr><td>{pr['index']}</td><td>{html.escape(pr['kind'])}</td>"
                         f"<td>{pr['entropy']:.4f}</td></tr>")
        parts.append("</table>")
    parts.append("</div></section>")

    # Steganography
    parts.append("<section class='card' id='steganography'><summary>Steganographic Heuristics</summary><div class='body'>")
    st = r.steganography
    if st.get("per_resource"):
        for pr in st["per_resource"]:
            parts.append(f"<div class='resource-card'><h4>Resource #{pr['index']} ({html.escape(pr.get('kind',''))})</h4>")
            if pr.get("mode"):
                parts.append(f"<p>Mode: <code>{html.escape(pr['mode'])}</code>, size {pr.get('size','—')}</p>")
            if pr.get("channels"):
                parts.append("<table class='tbl'><tr><th>Channel</th><th>LSB mean</th><th>Uniform?</th></tr>")
                for cname, cinfo in pr["channels"].items():
                    parts.append(f"<tr><td>{html.escape(cname)}</td><td>{cinfo['lsb_mean']}</td>"
                                 f"<td>{'yes' if cinfo['lsb_uniform'] else 'no'}</td></tr>")
                parts.append("</table>")
            if pr.get("palette"):
                pal = pr["palette"]
                parts.append(f"<p>Palette entries: {pal.get('entries','—')}, "
                             f"near-duplicate pairs: {pal.get('near_duplicate_pairs', 0)}</p>")
            parts.append("</div>")
    else:
        parts.append("<p class='note'>No steganographic signals surfaced (not a guarantee of absence).</p>")
    parts.append("</div></section>")

    # Metadata
    parts.append("<section class='card' id='metadata'><summary>Metadata</summary><div class='body'>")
    md = r.metadata
    if md.get("per_resource"):
        for pr in md["per_resource"]:
            parts.append(f"<div class='resource-card'><h4>Resource #{pr['index']}</h4>")
            parts.append(f"<pre class='mono' style='white-space:pre-wrap'>{html.escape(json.dumps(pr, indent=2, default=str))}</pre>")
            parts.append("</div>")
    else:
        parts.append("<p class='note'>No container metadata.</p>")
    parts.append("</div></section>")

    # Image
    parts.append("<section class='card' id='image'><summary>Image Analysis</summary><div class='body'>")
    ia = r.image_analysis
    if ia.get("per_resource"):
        parts.append("<table class='tbl'><tr><th>#</th><th>Kind</th><th>Format</th><th>Mode</th>"
                     "<th>Size</th><th>Aspect</th><th>Unique colors</th><th>Transparency</th></tr>")
        for pr in ia["per_resource"]:
            sz = pr.get("actual_size") or pr.get("declared_size") or "—"
            parts.append(f"<tr><td>{pr['index']}</td><td>{html.escape(pr.get('kind',''))}</td>"
                         f"<td>{html.escape(str(pr.get('format','')))}</td>"
                         f"<td>{html.escape(str(pr.get('mode','')))}</td>"
                         f"<td>{sz}</td><td>{pr.get('aspect_ratio','—')}</td>"
                         f"<td>{pr.get('unique_colors','—')}</td>"
                         f"<td>{pr.get('has_transparency','—')}</td></tr>")
        parts.append("</table>")
    else:
        parts.append("<p class='note'>No image data decoded.</p>")
    parts.append("</div></section>")

    # Indicators
    parts.append("<section class='card' id='indicators'><summary>Indicator Matching (offline)</summary><div class='body'>")
    ind = r.indicators
    checked = ind.get("checked", [])
    if checked:
        parts.append("<p>Checked sources:</p><ul>")
        for c in checked:
            parts.append(f"<li>{html.escape(str(c))}</li>")
        parts.append("</ul>")
    else:
        parts.append("<p class='note'>No indicator sources configured. Use --ioc-hashes, --ioc-strings, "
                     "or --yara-rules to enable offline matching.</p>")
    matches = ind.get("matches", [])
    if matches:
        parts.append(f"<p class='danger'><strong>{len(matches)} indicator match(es):</strong></p>")
        parts.append("<table class='tbl'><tr><th>Type</th><th>Value</th></tr>")
        for m in matches:
            parts.append(f"<tr><td>{html.escape(str(m.get('ioc_type','')))}</td>"
                         f"<td><code>{html.escape(str(m))}</code></td></tr>")
        parts.append("</table>")
    parts.append("</div></section>")

    # Findings
    parts.append("<section class='card' id='findings'><summary>Findings</summary><div class='body'>")
    parts.append("<div class='findings-controls'>")
    parts.append("<input id='f-search' type='search' placeholder='Search findings…'>")
    parts.append("<select id='f-sev'><option value='all'>All severities</option>")
    for sname in ["Critical", "High", "Medium", "Low", "Informational"]:
        parts.append(f"<option value='{sname}'>{sname}</option>")
    parts.append("</select>")
    parts.append("<select id='f-az'><option value='all'>All analyzers</option>")
    for an in sorted({f["analyzer"] for f in r.findings}):
        parts.append(f"<option value='{html.escape(an)}'>{html.escape(an)}</option>")
    parts.append("</select>")
    parts.append("<span class='muted' id='f-count'></span>")
    parts.append("</div>")
    if not r.findings:
        parts.append("<p class='note'>No findings emitted. Remember: absence of findings is not proof of safety.</p>")
    for f in sorted(r.findings, key=lambda x: (-_sev_rank(x["severity"]), x["analyzer"])):
        sev = f["severity"]
        parts.append(f"<div class='finding sev-{sev}' data-sev='{html.escape(sev)}' "
                     f"data-analyzer='{html.escape(f['analyzer'])}'>")
        parts.append("<div class='head'>")
        parts.append(f"<span class='badge sev-{sev}'>{html.escape(sev)}</span>")
        parts.append(f"<strong>{html.escape(f['finding_type'])}</strong>")
        parts.append(f"<span class='tag'>{html.escape(f['analyzer'])}</span>")
        parts.append(f"<span class='muted'>confidence: {html.escape(f['confidence'])}</span>")
        parts.append(f"<span class='muted'>detection: {html.escape(f['detection'])}</span>")
        if f.get("offset") is not None:
            parts.append(f"<span class='muted mono'>@0x{f['offset']:X}</span>")
        parts.append("</div>")
        parts.append(f"<div class='desc'>{html.escape(f['description'])}</div>")
        if f.get("evidence"):
            ev = "\n".join(str(x) for x in f["evidence"])
            parts.append(f"<div class='ev'>{html.escape(ev)}</div>")
        if f.get("recommendation"):
            parts.append(f"<div class='rec'>→ {html.escape(f['recommendation'])}</div>")
        if f.get("tags"):
            parts.append("<div>" + " ".join(f"<span class='tag'>{html.escape(t)}</span>" for t in f["tags"]) + "</div>")
        parts.append("</div>")
    parts.append("</div></section>")

    # Correlation
    parts.append("<section class='card' id='correlation'><summary>Correlation</summary><div class='body'>")
    for n in r.correlation_notes:
        parts.append(f"<div class='correlation-note'>{html.escape(n)}</div>")
    parts.append("</div></section>")

    # Config
    parts.append("<section class='card' id='config'><summary>Configuration</summary><div class='body'>")
    parts.append(f"<pre class='mono'>{html.escape(json.dumps(r.config, indent=2, default=str))}</pre>")
    if r.errors:
        parts.append("<h4 class='danger'>Errors</h4>")
        for e in r.errors:
            parts.append(f"<div class='correlation-note'>{html.escape(e)}</div>")
    parts.append("</div></section>")

    parts.append("</div>")  # /container
    parts.append("</main>")

    parts.append("<footer>")
    parts.append("UNICON — Unique Icon / Un-Icon / Unicorn. ")
    parts.append("Forensic analysis is evidence, not verdict. ")
    parts.append("Hashes establish equality, not authenticity. ")
    parts.append(f"Report generated {html.escape(r.finished_at)}. ")
    parts.append("</footer>")

    parts.append(f"<script>{_JS}</script>")
    parts.append("</body></html>")
    return "\n".join(parts)


def _stat_card(label: str, value: Any) -> str:
    return (f"<div style='background:var(--panel2);padding:12px;border-radius:8px;"
            f"border:1px solid var(--border)'>"
            f"<div class='muted' style='font-size:0.78rem;text-transform:uppercase;"
            f"letter-spacing:0.5px'>{html.escape(str(label))}</div>"
            f"<div style='font-size:1.5rem;font-weight:700;margin-top:4px'>{html.escape(str(value))}</div>"
            f"</div>")


def _sev_rank(sev: str) -> int:
    return {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Informational": 1}.get(sev, 0)
