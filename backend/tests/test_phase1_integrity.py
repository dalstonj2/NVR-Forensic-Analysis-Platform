"""
Phase 1 — Forensic Integrity Integration Tests
Member 3: Verifies hashing, manifest, and chain-of-custody modules.

Tests:
    1. SHA-256 correctness against known hashlib output
    2. Single-pass dual-hash (MD5 + SHA-256) correctness
    3. Derived file hashing
    4. Tamper detection — modified file must fail verification
    5. verify_hash() rejects None/empty baseline (Flaw 5 compliance)
    6. Manifest generation and metadata correctness
    7. Manifest save and reload roundtrip
    8. Manifest integrity verification — untampered file passes
    9. Manifest integrity verification — tampered file fails
    10. verify_manifest() with missing manifest file
    11. Integrity module clean import
    12. Custody event recorded in Merkle audit chain
    13. Custody chain returned in chronological order
    14. Unrecognised action code falls back to action string description
"""
import hashlib
import json
import os
import tempfile

import pytest

from app.models.case import Case
from app.models.evidence import EvidenceItem


# ──────────────────────────────────────────────
# Fixtures
# ──────────────────────────────────────────────

@pytest.fixture
def tmp_evidence_file():
    """Creates a temporary binary evidence file and removes it after the test."""
    data = b"FORENSIC_PHASE1_INTEGRITY_TEST_PAYLOAD"
    with tempfile.NamedTemporaryFile(delete=False, suffix=".raw") as f:
        f.write(data)
        path = f.name
    yield path, data
    if os.path.exists(path):
        os.unlink(path)


@pytest.fixture
def db_case(db_session):
    """Creates a minimal forensic Case in the test DB."""
    case = Case(
        case_number="CASE-INTEGRITY-001",
        title="Phase 1 Integrity Test Case",
        examiner_name="Test Examiner",
        description="Used for Member 3 Phase 1 integrity tests.",
    )
    db_session.add(case)
    db_session.flush()
    return case


@pytest.fixture
def db_evidence(db_session, db_case, tmp_evidence_file):
    """Creates a minimal EvidenceItem in the test DB linked to db_case."""
    path, data = tmp_evidence_file
    sha256 = hashlib.sha256(data).hexdigest()
    evidence = EvidenceItem(
        case_id=db_case.id,
        evidence_number="EVD-INTEGRITY-001",
        file_path=path,
        file_size_bytes=len(data),
        sha256_hash=sha256,
        status="HASHED",
    )
    db_session.add(evidence)
    db_session.flush()
    return evidence


# ──────────────────────────────────────────────
# 1. SHA-256 Correctness
# ──────────────────────────────────────────────

def test_sha256_matches_known_value(tmp_evidence_file):
    """SHA-256 output must exactly match standard hashlib computation."""
    from app.services.integrity.hashing import calculate_sha256

    path, data = tmp_evidence_file
    expected = hashlib.sha256(data).hexdigest()
    result = calculate_sha256(path)

    assert result == expected, f"SHA-256 mismatch: got {result}, expected {expected}"


# ──────────────────────────────────────────────
# 2. Single-pass Dual Hash
# ──────────────────────────────────────────────

def test_calculate_both_matches_individual(tmp_evidence_file):
    """Single-pass calculate_both() must produce same results as individual functions."""
    from app.services.integrity.hashing import calculate_md5, calculate_sha256, calculate_both

    path, _ = tmp_evidence_file
    expected_md5 = calculate_md5(path)
    expected_sha = calculate_sha256(path)

    md5_result, sha_result = calculate_both(path)

    assert md5_result == expected_md5
    assert sha_result == expected_sha


# ──────────────────────────────────────────────
# 3. Derived File Hash
# ──────────────────────────────────────────────

def test_calculate_derived_hash(tmp_evidence_file):
    """Derived hash must equal the SHA-256 of the same file."""
    from app.services.integrity.hashing import calculate_sha256, calculate_derived_hash

    path, _ = tmp_evidence_file
    assert calculate_derived_hash(path) == calculate_sha256(path)


# ──────────────────────────────────────────────
# 4. Tamper Detection
# ──────────────────────────────────────────────

def test_tampered_file_fails_verify_hash(tmp_evidence_file):
    """Appending a single byte must cause verify_hash() to return False."""
    from app.services.integrity.hashing import calculate_sha256, verify_hash

    path, data = tmp_evidence_file
    original_hash = calculate_sha256(path)

    with open(path, "ab") as f:
        f.write(b"\xDE\xAD\xBE\xEF")

    assert not verify_hash(path, original_hash), "Tampered file should not pass hash verification"


# ──────────────────────────────────────────────
# 5. Flaw 5 — None / Empty Baseline Guard
# ──────────────────────────────────────────────

@pytest.mark.parametrize("bad_hash", [None, "", "   ", "\t\n"])
def test_verify_hash_rejects_missing_baseline(tmp_evidence_file, bad_hash):
    """verify_hash() must return False for None or empty baseline (Flaw 5 compliance)."""
    from app.services.integrity.hashing import verify_hash

    path, _ = tmp_evidence_file
    assert verify_hash(path, bad_hash) is False


# ──────────────────────────────────────────────
# 6. Manifest Generation
# ──────────────────────────────────────────────

def test_generate_manifest_fields(tmp_evidence_file):
    """Manifest must contain all required forensic fields with correct values."""
    from app.services.integrity.manifest import generate_manifest

    path, data = tmp_evidence_file
    expected_sha = hashlib.sha256(data).hexdigest()
    expected_md5 = hashlib.md5(data).hexdigest()

    manifest = generate_manifest(
        evidence_id="EVD-001",
        file_path=path,
        source="Test Site A",
        examiner="Examiner Alice",
    )

    assert manifest["evidence_id"] == "EVD-001"
    assert manifest["sha256"] == expected_sha
    assert manifest["md5"] == expected_md5
    assert manifest["size_bytes"] == len(data)
    assert manifest["status"] == "PRESERVED"
    assert manifest["is_read_only"] is True
    assert manifest["source"] == "Test Site A"
    assert manifest["examiner"] == "Examiner Alice"
    assert "manifest_generated_at" in manifest
    assert "acquired_at" in manifest


# ──────────────────────────────────────────────
# 7. Manifest Save / Load Roundtrip
# ──────────────────────────────────────────────

def test_manifest_save_load_roundtrip(tmp_evidence_file):
    """Saved manifest must deserialize identically to the in-memory version."""
    from app.services.integrity.manifest import generate_manifest, save_manifest, load_manifest

    path, _ = tmp_evidence_file
    manifest = generate_manifest(evidence_id="EVD-RT-001", file_path=path)

    manifest_path = path + ".manifest.json"
    try:
        save_manifest(manifest, manifest_path)
        assert os.path.exists(manifest_path)

        loaded = load_manifest(manifest_path)
        assert loaded["sha256"] == manifest["sha256"]
        assert loaded["evidence_id"] == manifest["evidence_id"]
        assert loaded["size_bytes"] == manifest["size_bytes"]
        assert loaded["is_read_only"] is True
    finally:
        if os.path.exists(manifest_path):
            os.unlink(manifest_path)


# ──────────────────────────────────────────────
# 8. Manifest Verify — Untampered (Passes)
# ──────────────────────────────────────────────

def test_verify_manifest_untampered_passes(tmp_evidence_file):
    """verify_manifest() must return True for an unmodified evidence file."""
    from app.services.integrity.manifest import generate_manifest, save_manifest, verify_manifest

    path, _ = tmp_evidence_file
    manifest_path = path + ".manifest.json"
    try:
        save_manifest(generate_manifest("EVD-VERIFY-OK", path), manifest_path)
        assert verify_manifest(manifest_path) is True
    finally:
        if os.path.exists(manifest_path):
            os.unlink(manifest_path)


# ──────────────────────────────────────────────
# 9. Manifest Verify — Tampered (Fails)
# ──────────────────────────────────────────────

def test_verify_manifest_tampered_fails(tmp_evidence_file):
    """verify_manifest() must return False after evidence file modification."""
    from app.services.integrity.manifest import generate_manifest, save_manifest, verify_manifest

    path, _ = tmp_evidence_file
    manifest_path = path + ".manifest.json"
    try:
        save_manifest(generate_manifest("EVD-TAMPER-001", path), manifest_path)

        # Tamper with evidence after manifest was saved
        with open(path, "ab") as f:
            f.write(b"TAMPERED_BYTE_SEQUENCE")

        assert verify_manifest(manifest_path) is False
    finally:
        if os.path.exists(manifest_path):
            os.unlink(manifest_path)


# ──────────────────────────────────────────────
# 10. Manifest Verify — Missing Manifest
# ──────────────────────────────────────────────

def test_verify_manifest_missing_file():
    """verify_manifest() must return False if the manifest file does not exist."""
    from app.services.integrity.manifest import verify_manifest

    assert verify_manifest("/nonexistent/path/does_not_exist.manifest.json") is False


# ──────────────────────────────────────────────
# 11. Clean Module Import
# ──────────────────────────────────────────────

def test_integrity_module_clean_import():
    """The integrity package must export all required public symbols."""
    from app.services.integrity import (
        calculate_sha256,
        calculate_md5,
        calculate_both,
        calculate_derived_hash,
        verify_hash,
        generate_manifest,
        save_manifest,
        load_manifest,
        verify_manifest,
        CUSTODY_ACTIONS,
        record_custody_event,
        get_custody_chain,
    )
    # Verify all symbols are callable or non-None
    for symbol in [
        calculate_sha256, calculate_md5, calculate_both, calculate_derived_hash,
        verify_hash, generate_manifest, save_manifest, load_manifest, verify_manifest,
        record_custody_event, get_custody_chain,
    ]:
        assert callable(symbol), f"{symbol} should be callable"

    assert isinstance(CUSTODY_ACTIONS, dict)
    assert "ACQUIRED" in CUSTODY_ACTIONS
    assert "PRESERVED" in CUSTODY_ACTIONS


# ──────────────────────────────────────────────
# 12. Custody Event Recorded in Merkle Chain
# ──────────────────────────────────────────────

def test_custody_event_recorded(db_session, db_case, db_evidence):
    """record_custody_event() must produce a valid, HMAC-signed AuditLog entry."""
    from app.services.integrity.custody import record_custody_event, get_custody_chain

    log = record_custody_event(
        db=db_session,
        case_id=db_case.id,
        evidence_id=db_evidence.id,
        action="HASHED",
        actor="Test Examiner",
        reason="SHA-256 computed during ingestion",
        metadata={"sha256": db_evidence.sha256_hash},
    )

    assert log is not None
    assert log.action == "HASHED"
    assert log.actor == "Test Examiner"
    assert log.record_hash is not None and len(log.record_hash) > 0
    assert log.row_hmac is not None and len(log.row_hmac) > 0


# ──────────────────────────────────────────────
# 13. Custody Chain in Chronological Order
# ──────────────────────────────────────────────

def test_custody_chain_chronological_order(db_session, db_case, db_evidence):
    """get_custody_chain() must return events sorted by sequence_number ascending."""
    from app.services.integrity.custody import record_custody_event, get_custody_chain

    for action in ["ACQUIRED", "HASHED", "PRESERVED"]:
        record_custody_event(
            db=db_session,
            case_id=db_case.id,
            evidence_id=db_evidence.id,
            action=action,
            actor="Test Examiner",
        )

    chain = get_custody_chain(db_session, db_evidence.id)

    assert len(chain) >= 3
    sequences = [e["sequence"] for e in chain]
    assert sequences == sorted(sequences), "Custody chain must be in ascending sequence order"

    actions = [e["action"] for e in chain]
    assert "ACQUIRED" in actions
    assert "HASHED" in actions
    assert "PRESERVED" in actions


# ──────────────────────────────────────────────
# 14. Unknown Action Falls Back to Action String
# ──────────────────────────────────────────────

def test_custody_unknown_action_fallback(db_session, db_case, db_evidence):
    """Custom/unregistered action codes must be stored as-is in the description."""
    from app.services.integrity.custody import record_custody_event

    log = record_custody_event(
        db=db_session,
        case_id=db_case.id,
        evidence_id=db_evidence.id,
        action="CUSTOM_LAB_TRANSFER",
        actor="Lab Technician",
        reason="Off-site analysis required",
    )

    assert log.action == "CUSTOM_LAB_TRANSFER"
    assert "CUSTOM_LAB_TRANSFER" in log.description
