"""Re-exports for the parser subpackage."""
from .ico import parse_ico, looks_like_ico, IcoParseResult
from .png import parse_png, PngParseResult
from .bmp import parse_bmp_dib, BmpInfo

__all__ = [
    "parse_ico", "looks_like_ico", "IcoParseResult",
    "parse_png", "PngParseResult",
    "parse_bmp_dib", "BmpInfo",
]
