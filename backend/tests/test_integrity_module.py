"""
Forensic Integrity Module Unit Tests
Tests for cryptographic streaming hashing, manifest generation/verification,
and chain-of-custody tracking.
"""
import hashlib
import json
import os
import tempfile
from pathlib import Path
import pytest

from app.models.case import Case
from app.models.evidence import EvidenceItem
from app.services.integrity.hashing import (
    calculate_sha256,
    calculate_md5,
    calculate_both,
    calculate_derived_hash,
    verify_hash,
    CHUNK_SIZE,
)
from app.services.integrity.manifest import (
    generate_manifest,
    save_manifest,
    load_manifest,
    verify_manifest,
)
from app.services.integrity.custody import (
    CUSTODY_ACTIONS,
    record_custody_event,
    get_custody_chain,
)


@pytest.fixture
def sample_file():
    """Creates a temporary sample binary evidence file."""
    content = b"FORENSIC_EVIDENCE_STREAM_DATA_TEST_2026" * 100
    with tempfile.NamedTemporaryFile(delete=False, suffix=".raw") as f:
        f.write(content)
        path = f.name
    yield path, content
    if os.path.exists(path):
        os.unlink(path)


@pytest.fixture
def test_case_and_evidence(db_session):
    """Creates a test case and evidence record in the DB."""
    case = Case(
        case_number="CASE-INTEG-2026",
        title="Forensic Integrity Test Case",
        examiner_name="Gladys & Team",
    )
    db_session.add(case)
    db_session.flush()

    evidence = EvidenceItem(
        case_id=case.id,
        evidence_number="EVD-001",
        file_path="/tmp/sample.raw",
        file_size_bytes=1024,
        sha256_hash="dummy",
        detected_vendor="Generic",
        filesystem_type="RAW",
    )
    db_session.add(evidence)
    db_session.commit()
    return case, evidence


# ─── Hashing Tests ───────────────────────────────────────────────

def test_calculate_sha256(sample_file):
    path, content = sample_file
    expected = hashlib.sha256(content).hexdigest()
    assert calculate_sha256(path) == expected


def test_calculate_md5(sample_file):
    path, content = sample_file
    expected = hashlib.md5(content).hexdigest()
    assert calculate_md5(path) == expected


def test_calculate_both(sample_file):
    path, content = sample_file
    expected_md5 = hashlib.md5(content).hexdigest()
    expected_sha256 = hashlib.sha256(content).hexdigest()
    md5_val, sha256_val = calculate_both(path)
    assert md5_val == expected_md5
    assert sha256_val == expected_sha256


def test_calculate_derived_hash(sample_file):
    path, content = sample_file
    expected = hashlib.sha256(content).hexdigest()
    assert calculate_derived_hash(path) == expected


def test_verify_hash_success(sample_file):
    path, content = sample_file
    expected = hashlib.sha256(content).hexdigest()
    assert verify_hash(path, expected) is True
    assert verify_hash(path, expected.upper()) is True


def test_verify_hash_tampered(sample_file):
    path, _ = sample_file
    assert verify_hash(path, "0" * 64) is False
    assert verify_hash(path, "") is False
    assert verify_hash(path, None) is False


def test_missing_file_raises():
    with pytest.raises(FileNotFoundError):
        calculate_sha256("/non/existent/file.raw")


# ─── Manifest Tests ──────────────────────────────────────────────

def test_manifest_lifecycle(sample_file, tmp_path):
    path, content = sample_file
    manifest = generate_manifest(
        evidence_id="EVD-001",
        file_path=path,
        source="CCTV Server Room A",
        examiner="Gladys",
    )
    assert manifest["evidence_id"] == "EVD-001"
    assert manifest["sha256"] == hashlib.sha256(content).hexdigest()
    assert manifest["is_read_only"] is True

    manifest_file = tmp_path / "evidence.manifest.json"
    save_manifest(manifest, manifest_file)
    assert manifest_file.exists()

    loaded = load_manifest(manifest_file)
    assert loaded["sha256"] == manifest["sha256"]
    assert verify_manifest(manifest_file) is True


# ─── Custody Chain Tests ─────────────────────────────────────────

def test_custody_chain_recording(db_session, test_case_and_evidence):
    case, evidence = test_case_and_evidence

    log1 = record_custody_event(
        db=db_session,
        case_id=case.id,
        evidence_id=evidence.id,
        action="ACQUIRED",
        actor="Investigator Alice",
        reason="Initial seizure",
    )
    assert log1.id is not None
    assert "ACQUIRED" in log1.action

    log2 = record_custody_event(
        db=db_session,
        case_id=case.id,
        evidence_id=evidence.id,
        action="HASHED",
        actor="Investigator Alice",
        metadata={"sha256": "abc123"},
    )
    assert log2.id is not None

    chain = get_custody_chain(db_session, evidence.id)
    assert len(chain) == 2
    assert chain[0]["action"] == "ACQUIRED"
    assert chain[1]["action"] == "HASHED"
    assert "record_hash" in chain[0]
