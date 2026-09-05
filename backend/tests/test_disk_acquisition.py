"""
Automated Forensic Tests for Physical Disk Discovery, Software Write-Blocking,
Bit-Stream Acquisition, and Automated Chain-of-Custody Ingestion.
"""
import os
import time
import hashlib
import tempfile
import pytest
from pathlib import Path
from unittest.mock import patch, MagicMock

from app.services.write_blocker import WriteBlockerService
from app.services.disk_acquisition import (
    DiskDiscoveryService,
    DiskAcquisitionManager,
    AcquisitionTask,
    format_bytes,
)
from app.schemas.acquisition import AcquisitionStartRequest
from app.models.case import Case
from app.models.evidence import EvidenceItem
from app.models.audit_log import AuditLog


def test_format_bytes_utility():
    assert format_bytes(0) == "0 B"
    assert "1.0 KB" in format_bytes(1024) or "1.00 KB" in format_bytes(1024)
    assert "1.0 GB" in format_bytes(1024**3) or "1.00 GB" in format_bytes(1024**3)
    assert "4.0 TB" in format_bytes(4 * 1024**4) or "4.00 TB" in format_bytes(4 * 1024**4)


def test_disk_discovery_enumeration():
    disks = DiskDiscoveryService.list_disks()
    assert isinstance(disks, list)
    assert len(disks) > 0
    for disk in disks:
        assert disk.device_path
        assert disk.size_bytes >= 0
        assert isinstance(disk.is_read_only, bool)
        assert isinstance(disk.is_system_disk, bool)
        assert isinstance(disk.partitions, list)


def test_write_blocker_service():
    # Test on test file / dummy path
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(b"SAMPLE SURVEILLANCE DATA SECTOR")
        f_path = f.name

    try:
        # Status query
        status = WriteBlockerService.get_write_block_status(f_path)
        assert "is_read_only" in status
        assert "device_path" in status

        # Enable software write block
        res = WriteBlockerService.enable_software_write_block(f_path, force_unmount=False)
        assert res["device_path"] == f_path
        assert "method_applied" in res
    finally:
        if os.path.exists(f_path):
            os.unlink(f_path)


def test_bitstream_acquisition_and_dual_hashing():
    # Prepare 2MB test payload
    payload = b"DVR_SURVEILLANCE_STREAM_SECTOR_BLOCK" * 50000
    expected_sha256 = hashlib.sha256(payload).hexdigest()
    expected_md5 = hashlib.md5(payload).hexdigest()

    with tempfile.NamedTemporaryFile(delete=False) as src_f:
        src_f.write(payload)
        src_path = src_f.name

    out_dir = Path(tempfile.mkdtemp())
    try:
        req = AcquisitionStartRequest(
            device_path=src_path,
            case_id=1,
            evidence_number="EVD-TEST-001",
            output_directory=str(out_dir),
            output_filename="test_acquisition.raw",
            apply_software_write_block=False,
            chunk_size_bytes=64 * 1024,
            notes="Automated bit-stream test acquisition",
        )

        resp = DiskAcquisitionManager.start_acquisition(req)
        assert resp.task_id
        assert resp.source_device == src_path

        # Poll until completion
        task = DiskAcquisitionManager.get_task(resp.task_id)
        assert task is not None

        for _ in range(50):
            time.sleep(0.1)
            if task.status in ["COMPLETED", "FAILED"]:
                break

        assert task.status == "COMPLETED"
        assert task.bytes_processed == len(payload)
        assert task.sha256_hash == expected_sha256
        assert task.md5_hash == expected_md5
        assert task.bad_sectors_count == 0

        # Verify output file content and manifest
        out_file = Path(task.output_path)
        assert out_file.exists()
        assert out_file.read_bytes() == payload

        manifest = out_file.with_suffix(".acquisition_manifest.txt")
        assert manifest.exists()
        manifest_text = manifest.read_text()
        assert expected_sha256 in manifest_text
        assert expected_md5 in manifest_text
        assert "EVD-TEST-001" in manifest_text
    finally:
        if os.path.exists(src_path):
            os.unlink(src_path)
        import shutil
        shutil.rmtree(out_dir, ignore_errors=True)


def test_bad_sector_zero_filling_recovery():
    """Tests bad sector recovery and zero-fill alignment."""
    task_id = "test-bad-sector-task"
    req = AcquisitionStartRequest(
        device_path="/fake/dev/bad_drive",
        case_id=1,
        evidence_number="EVD-BAD-001",
    )
    task = AcquisitionTask(task_id, req)

    # Mock low-level read error and recovery
    with patch("os.lseek"), patch("os.read", side_effect=[b"VALID_SECTOR_DATA".ljust(512, b"\x00"), OSError("I/O Bad Sector Error")]):
        recovered = DiskAcquisitionManager._recover_bad_sectors(
            src_fd=99, start_offset=0, chunk_size=1024, sector_size=512, task=task
        )
        assert len(recovered) == 1024
        assert recovered.startswith(b"VALID_SECTOR_DATA")
        # Second 512 bytes must be zero-filled
        assert recovered[512:] == b"\x00" * 512
        assert task.bad_sectors_count == 1
        assert task.bad_sector_offsets == [512]


def test_acquisition_api_endpoints(client, db_session):
    # 1. Create a test Case
    case = Case(
        case_number="CASE-ACQ-2026",
        title="Physical Imaging Investigation",
        examiner_name="Detective Miller",
    )
    db_session.add(case)
    db_session.commit()
    db_session.refresh(case)

    # 2. Query connected devices
    dev_res = client.get("/api/v1/acquisition/devices")
    assert dev_res.status_code == 200
    devices = dev_res.json()
    assert isinstance(devices, list)
    assert len(devices) > 0

    # 3. Test Software Write Block Endpoint
    swb_res = client.post(
        "/api/v1/acquisition/software-write-block",
        json={"device_path": devices[0]["device_path"], "force_unmount": False},
    )
    assert swb_res.status_code == 200
    swb_data = swb_res.json()
    assert swb_data["device_path"] == devices[0]["device_path"]
    assert "is_read_only" in swb_data

    # 4. Prepare test source image for imaging
    with tempfile.NamedTemporaryFile(delete=False) as dummy_src:
        dummy_src.write(b"DHFS_TEST_HEADER" + b"\x00" * 1024)
        src_path = dummy_src.name

    out_dir = tempfile.mkdtemp()
    try:
        # 5. Start Acquisition
        start_payload = {
            "device_path": src_path,
            "case_id": case.id,
            "evidence_number": "EVD-ACQ-001",
            "output_directory": out_dir,
            "output_filename": "acquired_dhfs.raw",
            "apply_software_write_block": False,
            "chunk_size_bytes": 512,
            "notes": "Acquired physical media from NVR channel unit",
        }
        start_res = client.post("/api/v1/acquisition/start", json=start_payload)
        assert start_res.status_code == 202
        task_info = start_res.json()
        task_id = task_info["task_id"]

        # 6. Poll status
        completed = False
        for _ in range(50):
            time.sleep(0.1)
            stat_res = client.get(f"/api/v1/acquisition/status/{task_id}")
            assert stat_res.status_code == 200
            stat_data = stat_res.json()
            if stat_data["status"] == "COMPLETED":
                completed = True
                assert stat_data["sha256_hash"] is not None
                assert stat_data["md5_hash"] is not None
                break

        assert completed, "Acquisition task did not complete in time."

        # 7. Auto-Ingest into Case
        ingest_res = client.post(f"/api/v1/acquisition/auto-ingest/{task_id}")
        assert ingest_res.status_code == 201
        ev_data = ingest_res.json()
        assert ev_data["case_id"] == case.id
        assert ev_data["evidence_number"] == "EVD-ACQ-001"
        assert ev_data["sha256_hash"] is not None
        assert ev_data["md5_hash"] is not None

        # Verify DB EvidenceItem & Chain of Custody Audit Logs
        evidence_item = (
            db_session.query(EvidenceItem)
            .filter(EvidenceItem.id == ev_data["id"])
            .first()
        )
        assert evidence_item is not None
        assert evidence_item.sha256_hash == stat_data["sha256_hash"]

        audit_entries = (
            db_session.query(AuditLog)
            .filter(AuditLog.evidence_id == evidence_item.id)
            .all()
        )
        actions = [a.action for a in audit_entries]
        assert "ACQUIRED" in actions
        assert "HASHED" in actions

    finally:
        if os.path.exists(src_path):
            os.unlink(src_path)
        import shutil
        shutil.rmtree(out_dir, ignore_errors=True)
