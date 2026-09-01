"""
Phase 2 Member 3 Unit Tests — Forensic Integrity, Tamper Analysis & Court Reporting
Tests 4KB Merkle inclusion proofs, BSA 2023 Section 63 PDF reports with QR codes,
video tamper/gap detection, RTC drift synchronizer, and anti-forensic entropy scanning.
"""
import io
import sys
import subprocess
from datetime import datetime, timezone, timedelta
from pathlib import Path
import pytest

from app.parsers.base import ExtractedChunk
from app.services.integrity.merkle import (
    build_merkle_tree_from_stream,
    build_merkle_tree_from_file,
    verify_inclusion_proof,
    BLOCK_SIZE_4KB,
)
from app.services.integrity.hardware import (
    WriteBlockerGuard,
)
from app.services.integrity.tamper import (
    VideoTamperDetector,
    TamperAnomaly,
)
from app.services.integrity.time_sync import (
    TrueTimeDriftCorrector,
    TimeAnchor,
)
from app.services.integrity.entropy import (
    calculate_shannon_entropy,
    scan_stream_entropy,
)
from app.services.integrity.reports import (
    ForensicReportGenerator,
    ForensicReportData,
)


# ─── 1. Merkle Tree & Inclusion Proofs Tests ────────────────────

def test_merkle_tree_and_inclusion_proof(tmp_path):
    # Create 3 blocks of 4KB each
    b0 = b"A" * 4096
    b1 = b"B" * 4096
    b2 = b"C" * 4096
    data = b0 + b1 + b2

    stream = io.BytesIO(data)
    tree = build_merkle_tree_from_stream(stream, len(data), block_size=4096)

    assert tree.total_blocks == 3
    assert len(tree.root) == 64  # SHA-256 hex length

    # Generate proof for block 1 (b"B"*4096)
    proof_1 = tree.get_proof(1)
    assert proof_1.block_index == 1
    assert proof_1.merkle_root == tree.root

    # Verify inclusion with valid block
    is_valid = verify_inclusion_proof(b1, proof_1)
    assert is_valid is True

    # Verify inclusion fails with tampered block
    tampered_block = b"X" * 4096
    is_tampered_valid = verify_inclusion_proof(tampered_block, proof_1)
    assert is_tampered_valid is False


# ─── 2. Video Tamper & Anomaly Detection Tests ───────────────────

def test_video_tamper_gap_detection():
    detector = VideoTamperDetector(max_allowable_gap_seconds=10.0)
    base_time = datetime(2024, 8, 15, 12, 0, 0, tzinfo=timezone.utc)

    # Chunk 1: 12:00:00 to 12:01:00 (60s)
    c1 = ExtractedChunk(
        channel_number=1,
        start_time=base_time,
        end_time=base_time + timedelta(seconds=60),
        duration_seconds=60.0,
        byte_offset=0,
        size_bytes=1024,
    )
    # Chunk 2: 12:03:00 to 12:04:00 (Missing 120s interval between 12:01 and 12:03)
    c2 = ExtractedChunk(
        channel_number=1,
        start_time=base_time + timedelta(seconds=180),
        end_time=base_time + timedelta(seconds=240),
        duration_seconds=60.0,
        byte_offset=2048,
        size_bytes=1024,
    )

    report = detector.analyze_chunks([c1, c2])
    assert report.is_tampered is True
    assert report.risk_level in ("SUSPICIOUS", "TAMPERED_CONFIRMED")
    assert report.anomalies_detected >= 1
    assert report.anomalies[0].anomaly_type == "TIMESTAMP_GAP"
    assert report.anomalies[0].duration_seconds == 120.0


def test_video_tamper_clock_reversal():
    detector = VideoTamperDetector()
    base_time = datetime(2024, 8, 15, 12, 0, 0, tzinfo=timezone.utc)

    c1 = ExtractedChunk(
        channel_number=1,
        start_time=base_time,
        end_time=base_time + timedelta(seconds=60),
        duration_seconds=60.0,
        byte_offset=0,
        size_bytes=1024,
    )
    # Backward jump: start time is 11:59:00 (backward by 60s)
    c2 = ExtractedChunk(
        channel_number=1,
        start_time=base_time - timedelta(seconds=60),
        end_time=base_time,
        duration_seconds=60.0,
        byte_offset=2048,
        size_bytes=1024,
    )

    report = detector.analyze_chunks([c1, c2])
    assert report.risk_level == "TAMPERED_CONFIRMED"
    assert any(a.anomaly_type == "TIME_REVERSAL" for a in report.anomalies)


# ─── 3. True Time RTC Drift Corrector Tests ──────────────────────

def test_rtc_clock_drift_calibration():
    # CCTV DVR was set 2 hours behind actual time
    dvr_time = datetime(2024, 8, 15, 10, 0, 0, tzinfo=timezone.utc)
    actual_real_world_time = datetime(2024, 8, 15, 12, 0, 0, tzinfo=timezone.utc)

    anchor = TimeAnchor(
        dvr_timestamp=dvr_time,
        true_real_world_timestamp=actual_real_world_time,
        description="Witness entry event",
    )

    corrector = TrueTimeDriftCorrector(anchor=anchor)
    drift = corrector.calculate_drift(anchor)
    assert drift == 7200.0  # 2 hours in seconds

    chunk = ExtractedChunk(
        channel_number=1,
        start_time=dvr_time,
        end_time=dvr_time + timedelta(seconds=30),
        duration_seconds=30.0,
        byte_offset=0,
        size_bytes=512,
    )

    calibrated_chunks, result = corrector.calibrate_chunks([chunk])
    assert len(calibrated_chunks) == 1
    assert calibrated_chunks[0].start_time == actual_real_world_time
    assert calibrated_chunks[0].metadata["time_calibrated"] is True
    assert result.drift_offset_seconds == 7200.0


# ─── 4. Shannon Entropy & Zero-Wipe Scanner Tests ────────────────

def test_shannon_entropy_calculation():
    # Zero-filled data has 0 entropy
    zero_data = b"\x00" * 1024
    entropy_zero = calculate_shannon_entropy(zero_data)
    assert entropy_zero == 0.0

    # High-entropy random data (close to 8.0)
    import os
    random_data = os.urandom(4096)
    entropy_rand = calculate_shannon_entropy(random_data)
    assert entropy_rand > 7.5


def test_scan_stream_entropy():
    # 2 blocks: 1 zero block, 1 high-entropy block
    import os
    b0 = b"\x00" * 65536
    b1 = os.urandom(65536)
    stream = io.BytesIO(b0 + b1)

    entropy_map = scan_stream_entropy(stream, 131072, block_size=65536)
    assert entropy_map.total_sectors_scanned == 2
    assert entropy_map.zero_wiped_sectors_count == 1
    assert entropy_map.wiped_percentage == 50.0


# ─── 5. Court Report Generator (PDF & HTML) Tests ────────────────

def test_court_report_generation_pdf_and_html(tmp_path):
    generator = ForensicReportGenerator()
    
    report_data = ForensicReportData(
        case_number="CASE-2026-FSL-099",
        title="Armed Bank Heist Surveillance Evidence",
        examiner_name="Inspector Rajesh Kumar",
        examiner_agency="Central Forensic Science Laboratory (CFSL)",
        seizure_memo_number="MEMO-2026-781",
        evidence_number="EVID-001-HIK",
        evidence_filename="cctv_dvr_dump.raw",
        file_size_bytes=10485760,
        sha256_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        md5_hash="d41d8cd98f00b204e9800998ecf8427e",
        merkle_root="9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        detected_vendor="Hikvision (HIKFS)",
        total_channels=8,
        recovered_clips_count=14,
        tamper_status="VERIFIED_AUTHENTIC",
    )

    pdf_out = tmp_path / "forensic_report.pdf"
    html_out = tmp_path / "forensic_report.html"

    pdf_path = generator.generate_pdf_report(report_data, str(pdf_out))
    html_path = generator.generate_html_report(report_data, str(html_out))

    assert Path(pdf_path).exists()
    assert Path(pdf_path).stat().st_size > 1000  # PDF generated with content
    assert Path(html_path).exists()
    assert "Bharatiya Sakshya Adhiniyam" in Path(html_path).read_text(encoding="utf-8")


# ─── 6. Hardware Write-Blocker Guard Tests ───────────────────────

def test_write_blocker_guard(tmp_path):
    test_file = tmp_path / "evidence_read_only_test.bin"
    test_file.write_bytes(b"FORENSIC_RAW_DATA")

    # safe_open_readonly should open stream successfully
    stream = WriteBlockerGuard.safe_open_readonly(str(test_file))
    try:
        content = stream.read()
        assert content == b"FORENSIC_RAW_DATA"
    finally:
        stream.close()

    status = WriteBlockerGuard.is_read_only_mount(str(test_file))
    assert status is not None
