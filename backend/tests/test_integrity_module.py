import hashlib
from datetime import datetime, timezone

import pytest

from app.models.case import Case
from app.models.evidence import EvidenceItem
from app.services.integrity import (
    CHUNK_SIZE,
    calculate_both,
    calculate_derived_hash,
    calculate_md5,
    calculate_sha256,
    generate_manifest,
    get_custody_chain,
    record_custody_event,
    save_manifest,
    verify_hash,
    verify_manifest,
)


def test_integrity_hashing_functions_stream_expected_hashes(tmp_path):
    test_file = tmp_path / "sample_evidence.raw"
    payload = b"DVR/NVR forensic integrity sample" * 4096
    test_file.write_bytes(payload)

    expected_md5 = hashlib.md5(payload).hexdigest()
    expected_sha256 = hashlib.sha256(payload).hexdigest()

    assert CHUNK_SIZE == 1024 * 1024
    assert calculate_md5(test_file) == expected_md5
    assert calculate_sha256(test_file) == expected_sha256
    assert calculate_both(test_file) == (expected_md5, expected_sha256)
    assert calculate_derived_hash(test_file) == expected_sha256
    assert verify_hash(test_file, expected_sha256) is True
    assert verify_hash(test_file, "0" * 64) is False


def test_integrity_hashing_missing_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        calculate_sha256(tmp_path / "missing.raw")


def test_manifest_generation_and_verification_detects_tampering(tmp_path):
    evidence_file = tmp_path / "camera_disk.raw"
    evidence_file.write_bytes(b"preserved DVR disk image")

    manifest = generate_manifest(
        evidence_id="EV-001",
        file_path=evidence_file,
        source="Lab workstation",
        examiner="Detective Rao",
        acquired_at=datetime(2026, 8, 31, tzinfo=timezone.utc),
    )

    assert manifest["evidence_id"] == "EV-001"
    assert manifest["filename"] == "camera_disk.raw"
    assert manifest["size_bytes"] == evidence_file.stat().st_size
    assert manifest["sha256"] == hashlib.sha256(b"preserved DVR disk image").hexdigest()
    assert manifest["status"] == "PRESERVED"
    assert manifest["is_read_only"] is True

    manifest_path = save_manifest(manifest, tmp_path / "camera_disk.manifest.json")
    assert verify_manifest(manifest_path) is True

    evidence_file.write_bytes(b"modified DVR disk image")
    assert verify_manifest(manifest_path) is False


def test_custody_events_are_recorded_and_returned_in_sequence(db_session):
    case = Case(
        case_number="CASE-M3-001",
        title="Member 3 Integrity Test",
        examiner_name="Detective Rao",
        description="Integrity module custody test",
    )
    db_session.add(case)
    db_session.commit()
    db_session.refresh(case)

    evidence = EvidenceItem(
        case_id=case.id,
        evidence_number="EV-M3-001",
        file_path="C:/evidence/sample.raw",
        file_size_bytes=1024,
        md5_hash="a" * 32,
        sha256_hash="b" * 64,
        integrity_verified=True,
        status="PRESERVED",
    )
    db_session.add(evidence)
    db_session.commit()
    db_session.refresh(evidence)

    first = record_custody_event(
        db=db_session,
        case_id=case.id,
        evidence_id=evidence.id,
        action="ACQUIRED",
        actor="Detective Rao",
        description="Evidence acquired from DVR disk image.",
        metadata_json={"source": "DVR hard disk"},
    )
    second = record_custody_event(
        db=db_session,
        case_id=case.id,
        evidence_id=evidence.id,
        action="HASHED",
        actor="Detective Rao",
        description="Evidence hashes calculated.",
        metadata_json={"sha256": evidence.sha256_hash},
    )

    chain = get_custody_chain(db_session, evidence.id)

    assert [event["action"] for event in chain] == ["ACQUIRED", "HASHED"]
    assert [event["sequence_number"] for event in chain] == [
        first.sequence_number,
        second.sequence_number,
    ]
    assert chain[1]["previous_log_hash"] == chain[0]["record_hash"]


def test_custody_allows_custom_action_fallback(db_session):
    case = Case(
        case_number="CASE-M3-002",
        title="Member 3 Custom Custody Action Test",
        examiner_name="Detective Rao",
        description="Custom action custody test",
    )
    db_session.add(case)
    db_session.commit()
    db_session.refresh(case)

    evidence = EvidenceItem(
        case_id=case.id,
        evidence_number="EV-M3-002",
        file_path="C:/evidence/custom.raw",
        file_size_bytes=1024,
        integrity_verified=True,
        status="PRESERVED",
    )
    db_session.add(evidence)
    db_session.commit()
    db_session.refresh(evidence)

    log = record_custody_event(
        db=db_session,
        case_id=case.id,
        evidence_id=evidence.id,
        action="CUSTOM_LAB_TRANSFER",
        actor="Detective Rao",
        reason="Off-site validation required",
    )

    assert log.action == "CUSTOM_LAB_TRANSFER"
    assert "CUSTOM_LAB_TRANSFER" in log.description
