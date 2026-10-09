"""Report subpackage — re-exports renderers."""
from .terminal import render as render_terminal
from .json_report import render as render_json, write as write_json, render_many
from .html_report import render as render_html, write as write_html

__all__ = [
    "render_terminal", "render_json", "render_html",
    "write_json", "write_html", "render_many",
]
