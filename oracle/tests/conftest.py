"""Shared pytest fixtures for UNICON tests."""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / "corpus"


def pytest_configure(config):
    """Generate the test corpus if missing."""
    if not (CORPUS / "normal_16x16.ico").exists():
        subprocess.run([sys.executable, str(CORPUS / "generate.py")], check=True)


@pytest.fixture
def corpus_dir():
    return CORPUS


@pytest.fixture
def normal_ico():
    return CORPUS / "normal_16x16.ico"


@pytest.fixture
def png_ico():
    return CORPUS / "png_256.ico"


@pytest.fixture
def multi_res_ico():
    return CORPUS / "multi_res.ico"


@pytest.fixture
def appended_pe_ico():
    return CORPUS / "appended_pe.ico"


@pytest.fixture
def appended_zip_ico():
    return CORPUS / "appended_zip.ico"


@pytest.fixture
def suspicious_strings_ico():
    return CORPUS / "suspicious_strings.ico"


@pytest.fixture
def high_entropy_ico():
    return CORPUS / "high_entropy_blob.ico"


@pytest.fixture
def lsb_stego_ico():
    return CORPUS / "lsb_stego.ico"


@pytest.fixture
def polyglot_png():
    return CORPUS / "polyglot_png_ico.png"


@pytest.fixture
def duplicate_ico():
    return CORPUS / "duplicate_resources.ico"


@pytest.fixture
def bad_png_crc_ico():
    return CORPUS / "bad_png_crc.ico"


@pytest.fixture
def corrupted_header_ico():
    return CORPUS / "corrupted_header.ico"


@pytest.fixture
def truncated_ico():
    return CORPUS / "truncated.ico"
