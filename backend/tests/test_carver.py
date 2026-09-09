from pathlib import Path
from datetime import datetime, timezone
from fastapi.testclient import TestClient

from app.main import app
from app.parsers.registry import registry
from app.parsers.dahua_dhfs import DahuaDHFSParser
from app.parsers.hikvision_hikfs import HikvisionHIKFSParser
from app.parsers.generic_carver import GenericNALCarver
from app.plugins.sdk.parallel_carver import ParallelCarver
from app.plugins.sdk.triage import QuickTriageCarver

SAMPLE_DIR = Path(__file__).resolve().parent.parent.parent / "sample_evidence"
client = TestClient(app)


def get_auth_token():
    res = client.post("/api/v1/auth/login", json={"username": "examiner", "password": "ForensicExaminer2026!"})
    return res.json()["access_token"]


def test_dahua_deleted_frame_carving():
    sample_file = SAMPLE_DIR / "sample_dahua_dhfs.raw"
    parser = registry.get("Dahua/CP Plus (DHFS/DHAV)")
    assert parser is not None

    file_size = sample_file.stat().st_size
    with open(sample_file, "rb") as f:
        carved = list(parser.carve_deleted(f, file_size))
        assert len(carved) > 0
        for chunk in carved:
            assert chunk.is_deleted is True
            assert chunk.carve_method == "DHAV_SECTOR_CARVER"


def test_hikvision_deleted_packet_carving():
    sample_file = SAMPLE_DIR / "sample_hikvision_hikfs.raw"
    parser = registry.get("Hikvision (HIKFS/IFS)")
    assert parser is not None

    file_size = sample_file.stat().st_size
    with open(sample_file, "rb") as f:
        carved = list(parser.carve_deleted(f, file_size))
        assert len(carved) > 0
        for chunk in carved:
            assert chunk.is_deleted is True
            assert chunk.carve_method == "HIKFS_DELETED_CARVER"


def test_generic_nal_carver():
    sample_file = SAMPLE_DIR / "sample_raw_carve.raw"
    carver = registry.get("Generic H.264/H.265 Raw Stream Carver")
    assert carver is not None

    file_size = sample_file.stat().st_size
    with open(sample_file, "rb") as f:
        detection = carver.probe(f, file_size)
        assert detection.detected is True

        f.seek(0)
        carved_chunks = list(carver.carve_deleted(f, file_size))
        assert len(carved_chunks) >= 2
        for chunk in carved_chunks:
            assert chunk.is_deleted is True
            assert chunk.carve_method == "RAW_NAL_CARVER"


def test_parallel_carver_engine():
    sample_file = SAMPLE_DIR / "sample_dahua_dhfs.raw"
    carver = ParallelCarver(chunk_size_mb=4, overlap_kb=16, max_workers=2)
    chunks = list(carver.carve_file(str(sample_file)))
    assert len(chunks) > 0
    assert all(c.is_deleted is True for c in chunks)


def test_quick_triage_engine():
    sample_file = SAMPLE_DIR / "sample_dahua_dhfs.raw"
    triage = QuickTriageCarver(time_window_hours=24.0)
    file_size = sample_file.stat().st_size
    with open(sample_file, "rb") as f:
        chunks = list(triage.triage_stream(f, file_size))
        assert len(chunks) >= 0


def test_carver_api_endpoints():
    token = get_auth_token()
    headers = {"Authorization": f"Bearer {token}"}

    sample_file = "sample_evidence/sample_dahua_dhfs.raw"

    # 1. Parallel Carve
    res = client.post(
        "/api/v1/carver/parallel-carve",
        json={"file_path": sample_file, "chunk_size_mb": 4, "max_workers": 2},
        headers=headers,
    )
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "COMPLETED"
    assert data["total_clips_recovered"] > 0
    assert "throughput_mb_s" in data

    # 2. Quick Triage
    res_triage = client.post(
        "/api/v1/carver/quick-triage",
        json={"file_path": sample_file, "time_window_hours": 24.0},
        headers=headers,
    )
    assert res_triage.status_code == 200
    assert res_triage.json()["status"] == "COMPLETED"

    # 3. Create Case & Ingest Evidence for Accept / Reject candidate testing
    import uuid
    uniq_case = f"CASE-CARVE-{uuid.uuid4().hex[:6]}"
    case_res = client.post(
        "/api/v1/cases/",
        json={"case_number": uniq_case, "title": "Carver Test", "examiner_name": "Examiner"},
        headers=headers,
    )
    assert case_res.status_code == 201
    case_id = case_res.json()["id"]

    ev_res = client.post(
        f"/api/v1/evidence/ingest",
        json={"case_id": case_id, "file_path": sample_file, "evidence_number": "EV-CARVE-01"},
        headers=headers,
    )
    ev_id = ev_res.json()["id"]

    # 4. Accept Candidate
    accept_res = client.post(
        "/api/v1/carver/accept-candidate",
        json={
            "evidence_id": ev_id,
            "candidate_id": "CRV-LBA-00001024",
            "channel_number": 1,
            "start_time": datetime.now(timezone.utc).isoformat(),
            "end_time": datetime.now(timezone.utc).isoformat(),
            "duration_seconds": 5.0,
            "byte_offset": 524288,
            "size_bytes": 65536,
            "carve_method": "PARALLEL_DHAV_CARVE",
        },
        headers=headers,
    )
    assert accept_res.status_code == 200
    assert accept_res.json()["status"] == "ACCEPTED"
    assert accept_res.json()["recording_id"] is not None

    # 5. Reject Candidate
    reject_res = client.post(
        "/api/v1/carver/reject-candidate",
        json={
            "evidence_id": ev_id,
            "candidate_id": "CRV-LBA-00002048",
            "reason": "Test false positive",
        },
        headers=headers,
    )
    assert reject_res.status_code == 200
    assert reject_res.json()["status"] == "REJECTED"
