"""
Automated Forensic Test Suite for Video Transmuxing & Vendor Container Reconstruction.

Tests:
1. VideoTransmuxerService elementary stream de-encapsulation (DHAV, HKVS, UNVS, Annex-B)
2. Fast lossless and synthesized MP4 container generation
3. VendorContainerReconstructor for Dahua .dav, Hikvision .hik, and standard .mp4
4. API endpoint /{evidence_id}/recordings/{rec_id}/playable.mp4 (HTTP 200 & HTTP 206 Range seeking)
5. API endpoint /{evidence_id}/recordings/{rec_id}/export-format for .dav, .hik, .mp4, and .raw
"""

import os
import struct
from pathlib import Path
from datetime import datetime, timezone
import pytest

from app.services.video_transmuxer import VideoTransmuxerService
from app.services.vendor_container_reconstructor import (
    VendorContainerReconstructor,
    encode_dahua_timestamp,
)


def test_ffmpeg_binary_detection():
    """Verify that the static FFmpeg binary is properly detected and executable."""
    exe = VideoTransmuxerService.get_ffmpeg_binary()
    assert exe is not None
    assert len(exe) > 0


def test_extract_elementary_stream_dhav():
    """Verify DHAV packet de-encapsulation extracts Annex-B NAL units."""
    # Construct synthetic DHAV frame with 16-byte header
    dhav_frame = bytearray(16 + 32)
    dhav_frame[0:4] = b"DHAV"
    dhav_frame[4] = 0xFD  # I-frame
    dhav_frame[5] = 1     # Channel 1
    struct.pack_into("<H", dhav_frame, 6, 0)
    struct.pack_into("<I", dhav_frame, 8, 32)  # 32 bytes payload
    struct.pack_into("<I", dhav_frame, 12, 0x12345678)

    # NAL payload with 4-byte start code
    dhav_frame[16:20] = b"\x00\x00\x00\x01"
    dhav_frame[20] = 0x67  # SPS
    dhav_frame[21:48] = b"\xAA" * 27

    elementary, codec = VideoTransmuxerService.extract_elementary_stream(bytes(dhav_frame))
    assert codec == "h264"
    assert b"\x00\x00\x00\x01\x67" in elementary


def test_extract_elementary_stream_hkvs():
    """Verify HKVS packet de-encapsulation extracts Annex-B NAL units."""
    hkvs_packet = bytearray(16 + 32)
    hkvs_packet[0:4] = b"HKVS"
    hkvs_packet[4] = 1     # Channel 1
    hkvs_packet[5] = 0x00  # Active flag
    struct.pack_into("<H", hkvs_packet, 6, 0)
    struct.pack_into("<I", hkvs_packet, 8, 32)
    struct.pack_into("<I", hkvs_packet, 12, 1700000000)

    hkvs_packet[16:20] = b"\x00\x00\x00\x01"
    hkvs_packet[20] = 0x67  # SPS
    hkvs_packet[21:48] = b"\xBB" * 27

    elementary, codec = VideoTransmuxerService.extract_elementary_stream(bytes(hkvs_packet))
    assert codec == "h264"
    assert b"\x00\x00\x00\x01\x67" in elementary


def test_extract_elementary_stream_unvs():
    """Verify UNVS packet de-encapsulation extracts Annex-B NAL units."""
    unvs_packet = bytearray(16 + 32)
    unvs_packet[0:4] = b"UNVS"
    unvs_packet[4] = 1
    unvs_packet[16:20] = b"\x00\x00\x00\x01"
    unvs_packet[20] = 0x65  # IDR
    unvs_packet[21:48] = b"\xCC" * 27

    elementary, codec = VideoTransmuxerService.extract_elementary_stream(bytes(unvs_packet))
    assert codec == "h264"
    assert b"\x00\x00\x00\x01\x65" in elementary


def test_extract_elementary_stream_raw_annex_b():
    """Verify raw Annex-B stream passes through intact."""
    raw = b"\x00\x00\x00\x01\x67\x42\x00\x1E" + b"\xFF" * 64
    elementary, codec = VideoTransmuxerService.extract_elementary_stream(raw)
    assert codec == "h264"
    assert elementary == raw


def test_transmux_to_playable_mp4():
    """Verify transmuxer generates a valid, non-empty MP4 container and respects caching."""
    sample_bytes = b"\x00\x00\x00\x01\x67\x42\x00\x1E" + b"\x88\x99" * 256
    cache_key = f"test_rec_cache_{os.getpid()}"

    mp4_path = VideoTransmuxerService.transmux_to_playable_mp4(
        raw_bytes=sample_bytes,
        cache_key=cache_key,
        fps=25,
        channel_name="CH 1",
        time_str="2026-09-09 12:00:00 UTC",
        lba_info="LBA: 1000",
    )

    assert mp4_path.exists()
    assert mp4_path.stat().st_size > 512

    # Check that the file is an ISO-BMFF container (contains ftyp or moov box)
    with open(mp4_path, "rb") as f:
        head = f.read(128)
        assert b"ftyp" in head or b"moov" in head or b"mdat" in head

    # Repeat call should return cached file immediately
    cached_path = VideoTransmuxerService.transmux_to_playable_mp4(
        raw_bytes=sample_bytes,
        cache_key=cache_key,
    )
    assert cached_path == mp4_path


def test_reconstruct_dahua_dav():
    """Verify reconstruction of authentic Dahua .dav file with DHAV frames and trailer."""
    raw_payload = b"\x00\x00\x00\x01\x65" + b"\x12\x34" * 100
    dav_bytes = VendorContainerReconstructor.reconstruct_dahua_dav(
        raw_bytes=raw_payload,
        channel_number=2,
        start_time=datetime(2026, 9, 9, 10, 30, 0, tzinfo=timezone.utc),
    )

    assert len(dav_bytes) > len(raw_payload)
    assert dav_bytes.startswith(b"DHAV")
    # Verify DHAV trailer EOF marker (0xFF at offset 4)
    assert dav_bytes[-16:-12] == b"DHAV"
    assert dav_bytes[-12] == 0xFF


def test_reconstruct_hikvision_hik():
    """Verify reconstruction of authentic Hikvision .hik file with HKVS headers."""
    raw_payload = b"\x00\x00\x00\x01\x65" + b"\x56\x78" * 100
    hik_bytes = VendorContainerReconstructor.reconstruct_hikvision_hik(
        raw_bytes=raw_payload,
        channel_number=3,
        start_time=datetime(2026, 9, 9, 10, 30, 0, tzinfo=timezone.utc),
    )

    assert len(hik_bytes) > len(raw_payload)
    assert hik_bytes.startswith(b"HKVS")
    # Channel ID check
    assert hik_bytes[4] == 3


def test_api_playable_mp4_and_export_endpoints(client):
    """
    Full end-to-end integration test:
    1. Ingests synthetic Dahua disk image.
    2. Parses recording chunks.
    3. Requests /playable.mp4 (HTTP 200).
    4. Requests /playable.mp4 with Range header (HTTP 206 Partial Content).
    5. Requests /export-format for dav, hik, mp4, raw, and invalid formats.
    """
    # 1. Create case
    case_res = client.post(
        "/api/v1/cases/",
        json={"case_number": "CASE-VPLAY-001", "title": "Video Playback Case", "examiner_name": "Detective V"},
    )
    assert case_res.status_code == 201
    case_id = case_res.json()["id"]

    # 2. Ingest Dahua sample
    sample_file = Path(__file__).resolve().parent.parent.parent / "sample_evidence" / "sample_dahua_dhfs.raw"
    ingest_res = client.post(
        "/api/v1/evidence/ingest",
        json={
            "case_id": case_id,
            "evidence_number": "EVD-VPLAY-001",
            "file_path": str(sample_file),
            "description": "Evidence for Playable MP4 verification",
        },
    )
    assert ingest_res.status_code == 201
    evidence_id = ingest_res.json()["id"]

    # 3. Parse evidence
    parse_res = client.post(f"/api/v1/evidence/{evidence_id}/parse?carve_deleted=true")
    assert parse_res.status_code == 200

    # 4. Fetch recording
    recs_res = client.get(f"/api/v1/evidence/{evidence_id}/recordings")
    assert recs_res.status_code == 200
    recs = recs_res.json()
    assert len(recs) > 0
    rec_id = recs[0]["id"]

    # 5. Full MP4 stream request (HTTP 200)
    stream_res = client.get(f"/api/v1/evidence/{evidence_id}/recordings/{rec_id}/playable.mp4")
    assert stream_res.status_code == 200
    assert stream_res.headers["content-type"] == "video/mp4"
    assert stream_res.headers["accept-ranges"] == "bytes"
    assert len(stream_res.content) > 512

    # 6. Range seeking request (HTTP 206 Partial Content)
    range_res = client.get(
        f"/api/v1/evidence/{evidence_id}/recordings/{rec_id}/playable.mp4",
        headers={"Range": "bytes=0-255"},
    )
    assert range_res.status_code == 206
    assert range_res.headers["content-type"] == "video/mp4"
    assert "bytes 0-255/" in range_res.headers["content-range"]
    assert len(range_res.content) == 256

    # 7. Export in original Dahua .dav format
    dav_export = client.get(f"/api/v1/evidence/{evidence_id}/recordings/{rec_id}/export-format?format=dav")
    assert dav_export.status_code == 200
    assert ".dav" in dav_export.headers.get("content-disposition", "")
    assert dav_export.content.startswith(b"DHAV")

    # 8. Export in original Hikvision .hik format
    hik_export = client.get(f"/api/v1/evidence/{evidence_id}/recordings/{rec_id}/export-format?format=hik")
    assert hik_export.status_code == 200
    assert ".hik" in hik_export.headers.get("content-disposition", "")
    assert hik_export.content.startswith(b"HKVS")

    # 9. Export in universal court-ready MP4 format
    mp4_export = client.get(f"/api/v1/evidence/{evidence_id}/recordings/{rec_id}/export-format?format=mp4")
    assert mp4_export.status_code == 200
    assert mp4_export.headers["content-type"] == "video/mp4"
    assert ".mp4" in mp4_export.headers.get("content-disposition", "")
    assert len(mp4_export.content) > 512

    # 10. Export raw sector bytes
    raw_export = client.get(f"/api/v1/evidence/{evidence_id}/recordings/{rec_id}/export-format?format=raw")
    assert raw_export.status_code == 200
    assert ".raw" in raw_export.headers.get("content-disposition", "")
    assert len(raw_export.content) > 0

    # 11. Invalid format validation
    invalid_export = client.get(f"/api/v1/evidence/{evidence_id}/recordings/{rec_id}/export-format?format=avi")
    assert invalid_export.status_code == 422
