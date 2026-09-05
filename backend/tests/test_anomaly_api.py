"""
Tests for LLM Anomaly Review API endpoints.
"""
from fastapi.testclient import TestClient
from app.models.case import Case
from app.models.evidence import EvidenceItem


def test_get_synthetic_samples(client: TestClient):
    """Test retrieving synthetic forensic anomaly demonstration samples."""
    res = client.get("/api/v1/anomaly/samples")
    assert res.status_code == 200
    data = res.json()
    assert len(data) >= 3
    assert "case_id" in data[0]
    assert "anomaly_count" in data[0]
    assert "severity_summary" in data[0]


def test_ollama_status_endpoint(client: TestClient):
    """Test the Ollama connectivity check endpoint."""
    res = client.get("/api/v1/anomaly/ollama-status")
    assert res.status_code == 200
    data = res.json()
    assert "available" in data
    assert "url" in data


def test_generate_demo_report_fallback(client: TestClient):
    """
    Test generating an anomaly report for sample 0.
    Even when Ollama is offline, it must return a valid deterministic forensic report without error.
    """
    payload = {
        "sample_index": 0,
        "model": "llama3.2",
        "use_ollama": False,  # Test purely deterministic generation
    }
    res = client.post("/api/v1/anomaly/demo-report", json=payload)
    assert res.status_code == 200
    data = res.json()
    assert data["ollama_available"] is False
    assert len(data["anomalies"]) > 0
    assert "## Case Information" in data["deterministic_report"]
    assert "## Detected Anomalies" in data["deterministic_report"]
    assert "## Evidence Integrity Summary" in data["deterministic_report"]
    assert data["prompt"] != ""


def test_evaluate_real_evidence_item(client: TestClient, db_session):
    """Test evaluating an ingested database EvidenceItem."""
    case = Case(
        case_number="CASE-TEST-ANOMALY-01",
        title="Test Anomaly Case",
        examiner_name="Inspector Sharma",
    )
    db_session.add(case)
    db_session.commit()
    db_session.refresh(case)

    evidence = EvidenceItem(
        case_id=case.id,
        evidence_number="EVD-TEST-001",
        file_path="/tmp/fake_test.raw",
        file_size_bytes=1024,
        sha256_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        status="INGESTED",
        integrity_verified=False,
    )
    db_session.add(evidence)
    db_session.commit()
    db_session.refresh(evidence)

    res = client.post(f"/api/v1/anomaly/evaluate-evidence/{evidence.id}?use_ollama=false")
    assert res.status_code == 200
    data = res.json()
    assert data["case_data"]["case_id"] == "CASE-TEST-ANOMALY-01"
    assert "deterministic_report" in data
