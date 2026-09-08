import io
from pathlib import Path
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_recording_stream_and_download_endpoints(tmp_path, client):
    # 1. Create a case
    case_res = client.post(
        "/api/v1/cases/",
        json={"case_number": "CASE-STREAM-001", "title": "Stream Test Case", "examiner_name": "Examiner 1"},
    )
    assert case_res.status_code == 201
    case_id = case_res.json()["id"]

    # 2. Ingest test sample from sample_evidence
    sample_file = Path(__file__).resolve().parent.parent.parent / "sample_evidence" / "sample_dahua_dhfs.raw"

    ingest_res = client.post(
        "/api/v1/evidence/ingest",
        json={
            "case_id": case_id,
            "evidence_number": "EVD-STREAM-001",
            "file_path": str(sample_file),
            "description": "Test bitstream for streaming",
        },
    )
    assert ingest_res.status_code == 201
    evidence_id = ingest_res.json()["id"]

    # 3. Parse evidence
    parse_res = client.post(
        f"/api/v1/evidence/{evidence_id}/parse?carve_deleted=true",
    )
    assert parse_res.status_code == 200

    # 4. List recordings
    rec_res = client.get(
        f"/api/v1/evidence/{evidence_id}/recordings",
    )
    assert rec_res.status_code == 200
    recordings = rec_res.json()
    assert len(recordings) > 0
    rec_id = recordings[0]["id"]

    # 5. Test single recording endpoint
    single_res = client.get(
        f"/api/v1/evidence/{evidence_id}/recordings/{rec_id}",
    )
    assert single_res.status_code == 200
    assert single_res.json()["id"] == rec_id

    # 6. Test recording preview endpoint
    preview_res = client.get(
        f"/api/v1/evidence/{evidence_id}/recordings/{rec_id}/preview",
    )
    assert preview_res.status_code == 200
    pdata = preview_res.json()
    assert pdata["recording_id"] == rec_id
    assert "hex_sample" in pdata

    # 7. Test streaming endpoint
    stream_res = client.get(
        f"/api/v1/evidence/{evidence_id}/recordings/{rec_id}/stream",
    )
    assert stream_res.status_code == 200
    assert "X-Forensic-Byte-Offset" in stream_res.headers
    assert len(stream_res.content) > 0

    # 8. Test download endpoint
    down_res = client.get(
        f"/api/v1/evidence/{evidence_id}/recordings/{rec_id}/download",
    )
    assert down_res.status_code == 200
    assert "attachment" in down_res.headers.get("Content-Disposition", "")
    assert len(down_res.content) > 0

