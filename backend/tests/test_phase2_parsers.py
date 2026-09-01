"""
Phase 2 Member 4 Unit Tests — Vendor Parsers & Deep Carving Engine
Tests Hikvision, Dahua, CP Plus, Uniview/Hanwha plugins, parallel carver,
fragmented sector reassembly, audio demuxing, and bitstream repair.
"""
import io
import struct
import tempfile
from datetime import datetime, timezone, timedelta
from pathlib import Path
import pytest

from app.plugins.hikvision import (
    HikvisionHIKFSPlugin,
    decode_hikvision_timestamp,
    encode_hikvision_timestamp,
)
from app.plugins.dahua import (
    DahuaDHFSPlugin,
    decode_dahua_timestamp,
    encode_dahua_timestamp,
)
from app.plugins.cpplus import (
    CPPlusDHFSPlugin,
)
from app.plugins.uniview import (
    UniviewParser,
    decode_uniview_timestamp,
)
from app.plugins.sdk import (
    ParallelCarver,
    CarveStats,
    FragmentDescriptor,
    correlate_and_sort_fragments,
    reassemble_fragments_to_chunks,
    QuickTriageCarver,
    InterleavedAudioDemuxer,
    repair_orphan_h264_stream,
    has_h264_sps_pps,
)


# ─── 1. Hikvision Plugin Tests ───────────────────────────────────

def test_hikvision_timestamp_roundtrip():
    dt = datetime(2024, 8, 15, 14, 30, 45, tzinfo=timezone.utc)
    packed = encode_hikvision_timestamp(dt)
    decoded = decode_hikvision_timestamp(packed)
    assert decoded.year == 2024
    assert decoded.month == 8
    assert decoded.day == 15
    assert decoded.hour == 14
    assert decoded.minute == 30
    assert decoded.second == 45


def test_hikvision_probe_and_parse():
    plugin = HikvisionHIKFSPlugin()
    assert "Hikvision" in plugin.info.supported_vendors

    # Synthetic HIKFS disk image with 4 channels and 2 HKVS frames
    header = b"HIKF" + b"\x00" * 12 + struct.pack("<I", 4) + b"\x00" * 492
    
    # Frame 1: Channel 1 (0x00), I-frame (0x01), Epoch TS 1723732245, len 512
    f1 = b"HKVS\x00\x01\x00\x00" + struct.pack("<I", 1723732245) + struct.pack("<I", 512) + b"\x00" * 8 + b"\x11" * 512
    # Frame 2: Channel 2 (0x01), P-frame (0x02), Epoch TS 1723732247, len 256
    f2 = b"HKVS\x01\x02\x00\x00" + struct.pack("<I", 1723732247) + struct.pack("<I", 256) + b"\x00" * 8 + b"\x22" * 256

    data = header + f1 + f2
    stream = io.BytesIO(data)

    result = plugin.probe(stream, len(data))
    assert result.detected is True
    assert "Hikvision" in result.vendor_name
    assert result.confidence_score >= 90

    channels = plugin.parse_channels(stream, len(data))
    assert len(channels) == 4
    assert [c.channel_number for c in channels] == [1, 2, 3, 4]

    chunks = list(plugin.extract_recordings(stream, len(data)))
    assert len(chunks) >= 1

    carved = list(plugin.carve_deleted(stream, len(data)))
    assert len(carved) == 2
    assert carved[0].channel_number == 1
    assert carved[1].channel_number == 2


# ─── 2. Dahua & CP Plus Plugin Tests ─────────────────────────────

def test_dahua_timestamp_roundtrip():
    dt = datetime(2024, 11, 20, 18, 45, 10, tzinfo=timezone.utc)
    packed = encode_dahua_timestamp(dt)
    decoded = decode_dahua_timestamp(packed)
    assert decoded.year == 2024
    assert decoded.month == 11
    assert decoded.day == 20
    assert decoded.hour == 18
    assert decoded.minute == 45
    assert decoded.second == 10


def test_dahua_probe_and_extract():
    plugin = DahuaDHFSPlugin()
    assert "Dahua" in plugin.info.supported_vendors

    # Synthetic DHFS superblock with 2 channels
    sb = b"DHFS" + b"\x00" * 12 + struct.pack("<I", 2) + b"\x00" * 492
    
    # DHAV Frame 1: Ch 1 (0x00), I-Frame (0xFD), TS 1723732245, len 512, PTS 1000ms
    dhav1 = b"DHAV\x00\xfd\x00\x00" + struct.pack("<I", 1723732245) + struct.pack("<I", 512) + struct.pack("<I", 1000) + b"\x00" * 4 + b"\xaa" * 512
    # DHAV Frame 2: Ch 1 (0x00), P-Frame (0xFC), TS 1723732246, len 256, PTS 1040ms
    dhav2 = b"DHAV\x00\xfc\x00\x00" + struct.pack("<I", 1723732246) + struct.pack("<I", 256) + struct.pack("<I", 1040) + b"\x00" * 4 + b"\xbb" * 256

    data = sb + dhav1 + dhav2
    stream = io.BytesIO(data)

    result = plugin.probe(stream, len(data))
    assert result.detected is True
    assert result.confidence_score >= 90

    channels = plugin.parse_channels(stream, len(data))
    assert len(channels) == 2

    chunks = list(plugin.extract_recordings(stream, len(data)))
    assert len(chunks) >= 1
    assert chunks[0].channel_number == 1


def test_cpplus_probe():
    plugin = CPPlusDHFSPlugin()
    data = b"CPPL" + b"\x00" * 100 + b"DHAV\x00\xfd\x00\x00" + b"\x00" * 500
    stream = io.BytesIO(data)

    result = plugin.probe(stream, len(data))
    assert result.detected is True
    assert result.vendor_name == "CP Plus"
    assert result.confidence_score >= 90


# ─── 3. Uniview / Hanwha Plugin Tests ─────────────────────────────

def test_uniview_probe_and_carve():
    plugin = UniviewParser()
    assert "Uniview" in plugin.info.supported_vendors

    header = b"UNVF" + b"\x00" * 12 + struct.pack("<I", 3) + b"\x00" * 492
    f1 = b"UNVS\x00\x01\x00\x00" + struct.pack("<I", 1723732245) + struct.pack("<I", 256) + b"\x00" * 8 + b"\x33" * 256

    data = header + f1
    stream = io.BytesIO(data)

    res = plugin.probe(stream, len(data))
    assert res.detected is True
    assert "Uniview" in res.vendor_name

    channels = plugin.parse_channels(stream, len(data))
    assert len(channels) == 3

    carved = list(plugin.carve_deleted(stream, len(data)))
    assert len(carved) == 1
    assert carved[0].channel_number == 1


# ─── 4. Parallel Carver Tests ────────────────────────────────────

def test_parallel_carver_synthetic_file(tmp_path):
    # Build synthetic image file with DHAV and HKVS frames
    img_path = tmp_path / "evidence_synthetic.img"
    
    pad = b"\x00" * 1024
    dhav_frame = b"DHAV\x00\xfd\x00\x00" + struct.pack("<I", 1723732245) + struct.pack("<I", 256) + struct.pack("<I", 500) + b"\x00" * 4 + b"\x12" * 256
    hkvs_frame = b"HKVS\x01\x01\x00\x00" + struct.pack("<I", 1723732248) + struct.pack("<I", 128) + b"\x00" * 8 + b"\x34" * 128

    content = pad + dhav_frame + pad + hkvs_frame + pad
    img_path.write_bytes(content)

    carver = ParallelCarver(chunk_size_mb=1, overlap_kb=4, max_workers=2)
    stats_list = []
    
    chunks = list(carver.carve_file(str(img_path), progress_callback=lambda s: stats_list.append(s)))
    
    assert len(chunks) == 2
    assert any(c.channel_number == 1 for c in chunks)
    assert any(c.channel_number == 2 for c in chunks)
    assert len(stats_list) > 0


# ─── 5. Fragmented Sector Reassembly Tests ───────────────────────

def test_fragmented_sector_reassembly():
    base_time = datetime(2024, 8, 15, 10, 0, 0, tzinfo=timezone.utc)
    
    # 3 out-of-order fragments for Channel 1
    f1 = FragmentDescriptor(
        channel_number=1,
        sector_offset=100,
        byte_offset=51200,
        size_bytes=512,
        pts_ms=1000,
        timestamp=base_time,
        sequence_number=1,
    )
    f2 = FragmentDescriptor(
        channel_number=1,
        sector_offset=500,  # non-contiguous physical sector
        byte_offset=256000,
        size_bytes=512,
        pts_ms=1040,
        timestamp=base_time + timedelta(seconds=1),
        sequence_number=2,
    )
    f3 = FragmentDescriptor(
        channel_number=1,
        sector_offset=200,  # out-of-order sector
        byte_offset=102400,
        size_bytes=512,
        pts_ms=1080,
        timestamp=base_time + timedelta(seconds=2),
        sequence_number=3,
    )

    # Pass in shuffled order: f2, f3, f1
    chunks = reassemble_fragments_to_chunks([f2, f3, f1], vendor_name="Dahua")
    
    assert len(chunks) == 1
    chunk = chunks[0]
    assert chunk.channel_number == 1
    assert chunk.start_time == base_time
    assert chunk.size_bytes == 1536
    assert chunk.metadata["fragment_count"] == 3
    assert chunk.metadata["out_of_order_stitched"] is True


# ─── 6. Audio Demuxer & Bitstream Repair Tests ───────────────────

def test_interleaved_audio_demuxer():
    demuxer = InterleavedAudioDemuxer()
    
    # DHAV Audio Frame (type 0xF0)
    audio_frame = b"DHAV\x00\xf0\x00\x00" + struct.pack("<I", 1723732245) + struct.pack("<I", 160) + struct.pack("<I", 2000) + b"\x00" * 4 + b"\xff" * 160
    
    packet = demuxer.parse_dhav_audio(audio_frame, 0)
    assert packet is not None
    assert packet.codec == "G.711u"
    assert packet.channel_number == 1
    assert packet.size_bytes == 160
    assert packet.pts_ms == 2000


def test_bitstream_repair_sps_pps():
    # Stream missing SPS/PPS (only contains an IDR slice)
    raw_idr_slice = b"\x00\x00\x00\x01\x65\x88\x80\x00" + b"\x00" * 100
    
    has_sps, has_pps = has_h264_sps_pps(raw_idr_slice)
    assert has_sps is False
    assert has_pps is False

    repaired = repair_orphan_h264_stream(raw_idr_slice, codec="H.264")
    
    rep_has_sps, rep_has_pps = has_h264_sps_pps(repaired)
    assert rep_has_sps is True
    assert rep_has_pps is True
    assert len(repaired) > len(raw_idr_slice)


# ─── 7. Quick Triage Carver Tests ────────────────────────────────

def test_quick_triage_carver():
    plugin = DahuaDHFSPlugin()
    now = datetime.now(timezone.utc)

    # Frame within last 1 hour using Dahua packed timestamp
    recent_dt = now - timedelta(minutes=30)
    recent_ts = encode_dahua_timestamp(recent_dt)
    dhav_recent = b"DHAV\x00\xfd\x00\x00" + struct.pack("<I", recent_ts) + struct.pack("<I", 256) + struct.pack("<I", 100) + b"\x00" * 4 + b"\x55" * 256

    stream = io.BytesIO(dhav_recent)
    triage = QuickTriageCarver(time_window_hours=2.0)
    
    results = list(triage.triage_stream(stream, len(dhav_recent), vendor_parser=plugin))
    assert len(results) >= 1
    assert results[0].metadata["triage_priority"] in ("HIGH_RECENT", "HIGH_DELETED")
