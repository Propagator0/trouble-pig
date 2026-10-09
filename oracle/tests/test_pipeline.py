"""End-to-end pipeline tests."""
from __future__ import annotations

from unicon.core.pipeline import analyze as run_pipeline
from unicon.config import default_config


def _sevs(report):
    return {f["severity"] for f in report.findings}


def test_normal_ico_clean(normal_ico):
    r = run_pipeline(normal_ico)
    assert r.risk_assessment["overall_severity"] in ("Informational", "Low")
    assert len(r.findings) <= 1  # at most an informational


def test_appended_pe_flagged(appended_pe_ico):
    r = run_pipeline(appended_pe_ico)
    assert r.risk_assessment["overall_severity"] in ("High", "Critical", "Medium")
    types = {f["finding_type"] for f in r.findings}
    assert "embedded_signature" in types or any("trailing" in t for t in types)


def test_appended_zip_flagged(appended_zip_ico):
    r = run_pipeline(appended_zip_ico)
    types = {f["finding_type"] for f in r.findings}
    assert "embedded_signature" in types


def test_suspicious_strings_flagged(suspicious_strings_ico):
    r = run_pipeline(suspicious_strings_ico)
    assert r.risk_assessment["overall_severity"] in ("High", "Critical")
    cats = {f["finding_type"] for f in r.findings}
    assert "url_strings" in cats
    assert "powershell_strings" in cats


def test_high_entropy_flagged(high_entropy_ico):
    r = run_pipeline(high_entropy_ico)
    assert r.risk_assessment["overall_severity"] in ("High", "Medium")
    assert r.entropy["file_entropy"] > 6.0


def test_lsb_stego_flagged(lsb_stego_ico):
    r = run_pipeline(lsb_stego_ico)
    # At least one stego-related finding
    assert any(f["analyzer"] == "steganography" for f in r.findings) or \
           any("steganography" in (f.get("tags") or []) for f in r.findings)


def test_polyglot_extension_mismatch(polyglot_png):
    r = run_pipeline(polyglot_png)
    types = {f["finding_type"] for f in r.findings}
    assert "extension_mismatch" in types


def test_duplicate_resources_flagged(duplicate_ico):
    r = run_pipeline(duplicate_ico)
    types = {f["finding_type"] for f in r.findings}
    assert "duplicate_resource_bytes" in types


def test_bad_png_crc_flagged(bad_png_crc_ico):
    r = run_pipeline(bad_png_crc_ico)
    types = {f["finding_type"] for f in r.findings}
    assert "png_bad_crc" in types


def test_truncated_flagged(truncated_ico):
    r = run_pipeline(truncated_ico)
    assert r.container.get("truncated") is True
    assert r.risk_assessment["overall_severity"] in ("High", "Medium", "Critical")


def test_hashes_present(normal_ico):
    r = run_pipeline(normal_ico)
    assert "sha256" in r.hashes
    assert "sha512" in r.hashes
    assert "sha1" in r.hashes  # legacy
    assert "md5" in r.hashes   # legacy
    assert len(r.hashes["sha256"]) == 64


def test_json_serializable(normal_ico):
    import json
    r = run_pipeline(normal_ico)
    s = r.to_json()
    d = json.loads(s)
    assert d["source"].endswith("normal_16x16.ico")
    assert "risk_assessment" in d


def test_html_report_generates(normal_ico):
    from unicon.report import render_html
    r = run_pipeline(normal_ico)
    html = render_html(r)
    assert "<!doctype html>" in html
    assert "UNICON" in html
    assert "Executive Summary" in html
