"""
DVR/NVR Forensic SDK & Vendor Plugin Stubs Unit Tests
Verifies SDK re-exports, binary detector helpers, extraction, recovery, and vendor stubs.
"""
import io
import tempfile
from pathlib import Path
import pytest

from app.plugins.sdk import (
    BaseDVRParser,
    ChannelInfo,
    ExtractedChunk,
    DetectionResult,
    ParserInfo,
    register_parser,
    read_sector,
    scan_for_magic,
    score_signatures,
    extract_bytes_to_file,
    DELETION_MARKER_DAHUA,
    DELETION_MARKER_HIKVISION,
    DELETION_MARKER_GENERIC,
    DELETION_MARKERS,
    H264_START_CODE_4BYTE,
    H264_START_CODE_3BYTE,
    H265_START_CODE_4BYTE,
    scan_for_deleted_sectors,
)
from app.plugins import hikvision as hikvision_plugin
from app.plugins import dahua as dahua_plugin
from app.plugins import cpplus as cpplus_plugin


# ─── SDK Imports & Base Re-exports ───────────────────────────────

def test_sdk_clean_imports():
    assert BaseDVRParser is not None
    assert ChannelInfo is not None
    assert ExtractedChunk is not None
    assert DetectionResult is not None
    assert ParserInfo is not None
    assert callable(register_parser)


# ─── Detector Helpers Tests ──────────────────────────────────────

def test_read_sector():
    data = b"A" * 512 + b"B" * 512 + b"C" * 512
    stream = io.BytesIO(data)

    sector_0 = read_sector(stream, 0, sector_size=512)
    sector_1 = read_sector(stream, 1, sector_size=512)
    sector_2 = read_sector(stream, 2, sector_size=512)

    assert sector_0 == b"A" * 512
    assert sector_1 == b"B" * 512
    assert sector_2 == b"C" * 512


def test_scan_for_magic():
    data = b"\x00" * 100 + b"DHAV" + b"\x00" * 100
    stream = io.BytesIO(data)

    offset = scan_for_magic(stream, b"DHAV")
    assert offset == 100

    not_found = scan_for_magic(stream, b"HIKF")
    assert not_found is None


def test_score_signatures():
    data = b"HEADER_HIKF_AND_HKVS_RECORDING_DATA"
    stream = io.BytesIO(data)

    # Both signatures present -> 100%
    score_full = score_signatures(stream, [b"HIKF", b"HKVS"])
    assert score_full == 100

    # 1 of 2 present -> 50%
    score_half = score_signatures(stream, [b"HIKF", b"MISSING"])
    assert score_half == 50

    # None present -> 0%
    score_none = score_signatures(stream, [b"NONEXISTENT", b"MISSING"])
    assert score_none == 0

    # Empty list -> 0%
    assert score_signatures(stream, []) == 0


# ─── Extractor Helper Tests ──────────────────────────────────────

def test_extract_bytes_to_file(tmp_path):
    payload = b"0123456789" * 100
    stream = io.BytesIO(payload)

    out_file = tmp_path / "extracted.bin"
    result_path = extract_bytes_to_file(
        stream=stream,
        byte_offset=10,
        size_bytes=20,
        output_path=out_file,
    )

    assert result_path.exists()
    assert result_path.read_bytes() == payload[10:30]


# ─── Recovery Helpers Tests ──────────────────────────────────────

def test_deletion_markers_and_start_codes():
    assert DELETION_MARKER_DAHUA == b"\xfe\xfe\xfe\xfe"
    assert DELETION_MARKER_HIKVISION == b"\xff\xff\xff\xff"
    assert DELETION_MARKER_GENERIC == b"\x00\x00\x00\x00"
    assert DELETION_MARKERS["dahua"] == b"\xfe\xfe\xfe\xfe"

    assert H264_START_CODE_4BYTE == b"\x00\x00\x00\x01"
    assert H264_START_CODE_3BYTE == b"\x00\x00\x01"
    assert H265_START_CODE_4BYTE == b"\x00\x00\x00\x01"


def test_scan_for_deleted_sectors():
    # Construct 4 sectors of 512 bytes each
    sec0 = b"VALID_DATA_" + b"\x00" * 501
    sec1 = b"\xfe\xfe\xfe\xfe" + b"\x00" * 508  # Deleted Dahua
    sec2 = b"ANOTHER_VALID" + b"\x00" * 499
    sec3 = b"\xfe\xfe\xfe\xfe" + b"\x11" * 508  # Deleted Dahua

    stream = io.BytesIO(sec0 + sec1 + sec2 + sec3)
    deleted = scan_for_deleted_sectors(stream, DELETION_MARKER_DAHUA, sector_size=512)

    assert deleted == [1, 3]


# ─── Vendor Stubs Tests ──────────────────────────────────────────

def test_hikvision_plugin_stub():
    assert hikvision_plugin.VENDOR == "Hikvision"
    assert hikvision_plugin.FILESYSTEM == "HIKFS"
    assert b"HIKF" in hikvision_plugin.MAGIC_BYTES
    assert b"HKVS" in hikvision_plugin.MAGIC_BYTES


def test_dahua_plugin_stub():
    assert dahua_plugin.VENDOR == "Dahua"
    assert dahua_plugin.FILESYSTEM == "DHFS"
    assert b"DHAV" in dahua_plugin.MAGIC_BYTES


def test_cpplus_plugin_stub():
    assert cpplus_plugin.VENDOR == "CP Plus"
    assert cpplus_plugin.FILESYSTEM == "DHFS"
    assert b"DHAV" in cpplus_plugin.MAGIC_BYTES
