"""Tests for string extraction and classification."""
from __future__ import annotations

from unicon.analyzers.strings import analyze
from unicon.config import default_config


def test_url_detected():
    data = b"hello http://evil.example.com/payload world"
    cfg = default_config()
    summary, findings = analyze(data, cfg)
    assert summary["by_category"].get("url", 0) >= 1
    assert any(f.finding_type == "url_strings" for f in findings)


def test_powershell_detected():
    data = b"powershell -EncodedCommand SGVsbG8=" + b" " * 4 + b"Invoke-Expression"
    cfg = default_config()
    summary, findings = analyze(data, cfg)
    assert summary["by_category"].get("powershell", 0) >= 1
    assert any(f.finding_type == "powershell_strings" for f in findings)


def test_javascript_detected():
    data = b"eval(String.fromCharCode(...)) document.write('<iframe src=...')"
    cfg = default_config()
    summary, findings = analyze(data, cfg)
    assert summary["by_category"].get("javascript", 0) >= 1


def test_base64_detected():
    data = b"A" * 120  # long base64-looking
    cfg = default_config()
    summary, findings = analyze(data, cfg)
    assert summary["by_category"].get("base64", 0) >= 1


def test_utf16le_detected():
    # 'powershell' in UTF-16LE
    data = "powershell -enc SGVsbG8=".encode("utf-16-le")
    cfg = default_config()
    summary, findings = analyze(data, cfg)
    assert summary["utf16le_strings"] >= 1
    assert summary["by_category"].get("powershell", 0) >= 1


def test_suspicious_strings_corpus(suspicious_strings_ico):
    data = suspicious_strings_ico.read_bytes()
    cfg = default_config()
    summary, findings = analyze(data, cfg)
    cats = summary["by_category"]
    assert cats.get("url", 0) >= 1
    assert cats.get("powershell", 0) >= 1
    assert cats.get("base64", 0) >= 1


def test_registry_key_detected():
    data = b"HKLM\\Software\\Classes\\exefile\\shell\\open\\command"
    cfg = default_config()
    summary, _ = analyze(data, cfg)
    assert summary["by_category"].get("registry", 0) >= 1


def test_short_strings_filtered():
    # Single short string should not be catalogued
    data = b"hi"
    cfg = default_config()
    summary, _ = analyze(data, cfg)
    assert summary["total_strings"] == 0 or all(
        v == 0 for v in summary["by_category"].values())
