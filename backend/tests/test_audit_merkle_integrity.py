import io
import math
import hashlib
import hmac
from datetime import datetime, timezone
import pytest
from sqlalchemy import text

from app.core.security import (
    compute_audit_record_hash,
    sign_audit_record,
    compute_metadata_hmac,
    verify_metadata_hmac,
    get_audit_hmac_secret,
    get_evidence_hmac_secret,
    SecuritySecretError,
    create_access_token,
)
from app.core.rbac import UserRole
from app.models.case import Case
from app.models.audit_log import AuditLog
from app.models.user import User
from app.services.case_service import CaseService
from app.services.integrity.merkle import (
    build_merkle_tree_from_stream,
    verify_inclusion_proof,
    verify_hash_inclusion_proof,
    MerkleInclusionProof,
    sha256_hash,
)


def test_untampered_audit_chain_verifies_valid(client, db_session):
    """Verifies that a genuine, untampered case audit chain validates successfully."""
    # 1. Create a Case
    case_res = client.post("/api/v1/cases/", json={
        "case_number": "CASE-AUDIT-VALID-01",
        "title": "Untampered Chain Verification",
        "examiner_name": "Detective Valid",
        "description": "Clean audit chain test",
    })
    assert case_res.status_code == 201
    case_id = case_res.json()["id"]

    # 2. Add custody transfer
    client.post(f"/api/v1/cases/{case_id}/transfer-custody", json={
        "new_examiner_name": "Detective Transfer",
        "reason": "Routine handover",
    })

    # 3. Add custom audit log entry with metadata
    case = db_session.query(Case).filter(Case.id == case_id).first()
    CaseService.log_audit(
        db=db_session,
        case_id=case.id,
        action="EXAMINATION_START",
        actor="Detective Transfer",
        description="Formal examination initiated on evidence.",
        metadata_json={"workstation": "WS-FORENSIC-01", "tool_version": "v1.0.0"},
    )

    # 4. Verify chain via service and API
    verify_res = client.get(f"/api/v1/cases/{case_id}/audit-logs/verify-chain")
    assert verify_res.status_code == 200
    res_data = verify_res.json()
    assert res_data["chain_valid"] is True
    assert res_data["verified_entries"] == 3
    assert res_data["head_hash"] is not None
    assert "intact" in res_data["message"].lower()


def test_audit_description_ciphertext_corruption_fails_closed(db_session):
    """Verifies that corrupted raw ciphertext in an audit entry fails closed during chain verification."""
    case = Case(
        case_number="CASE-TAMPER-DESC-01",
        title="Description Corruption Test",
        examiner_name="Detective Desc",
        description="Initial description",
    )
    db_session.add(case)
    db_session.commit()
    db_session.refresh(case)

    log1 = CaseService.log_audit(
        db=db_session,
        case_id=case.id,
        action="INGEST",
        actor="Detective Desc",
        description="Original authentic description recorded during ingest.",
    )
    log1_id = log1.id

    # Corrupt the raw ciphertext directly in the database
    db_session.execute(text("DROP TRIGGER IF EXISTS prevent_audit_log_update"))
    db_session.execute(
        text("UPDATE audit_logs SET description = 'CORRUPTED_RAW_CIPHERTEXT' WHERE id = :log_id"),
        {"log_id": log1_id}
    )
    db_session.commit()
    db_session.expire_all()

    result = CaseService.verify_case_audit_chain(db_session, case.id)
    assert result["chain_valid"] is False
    assert "tampering detected" in result["error"].lower() or "decryption" in result["error"].lower()


def test_audit_description_content_tampering_fails_closed(db_session):
    """Verifies that modifying decrypted content (valid ciphertext, forged plaintext) fails record_hash verification."""
    from app.core.encryption import get_encryption_cipher
    case = Case(
        case_number="CASE-TAMPER-DESC-02",
        title="Description Content Tamper Test",
        examiner_name="Detective Desc",
        description="Initial description",
    )
    db_session.add(case)
    db_session.commit()
    db_session.refresh(case)

    log1 = CaseService.log_audit(
        db=db_session,
        case_id=case.id,
        action="INGEST",
        actor="Detective Desc",
        description="Original authentic description recorded during ingest.",
    )
    log1_id = log1.id

    # Generate valid Fernet ciphertext for forged text, but record_hash still reflects original text
    cipher = get_encryption_cipher()
    enc_tampered = cipher.encrypt(b"MALICIOUSLY ALTERED FORENSIC LOG DESCRIPTION").decode("utf-8")
    db_session.execute(text("DROP TRIGGER IF EXISTS prevent_audit_log_update"))
    db_session.execute(
        text("UPDATE audit_logs SET description = :new_desc WHERE id = :log_id"),
        {"new_desc": enc_tampered, "log_id": log1_id}
    )
    db_session.commit()
    db_session.expire_all()

    result = CaseService.verify_case_audit_chain(db_session, case.id)
    assert result["chain_valid"] is False
    assert result["tampered_entry_id"] == log1_id
    assert "Record hash mismatch / content tampering detected" in result["error"]


def test_audit_action_and_actor_tampering_fails_closed(db_session):
    """Verifies that altering action or actor in an audit entry fails closed."""
    case = Case(
        case_number="CASE-TAMPER-ACTOR-01",
        title="Actor Tamper Test",
        examiner_name="Detective Actor",
        description="Actor test",
    )
    db_session.add(case)
    db_session.commit()
    db_session.refresh(case)

    log = CaseService.log_audit(
        db=db_session,
        case_id=case.id,
        action="ORIGINAL_ACTION",
        actor="AuthorizedOfficer",
        description="Legitimate action.",
    )

    # Tamper with actor
    db_session.execute(text("DROP TRIGGER IF EXISTS prevent_audit_log_update"))
    db_session.execute(
        text("UPDATE audit_logs SET actor = 'ImpostorActor' WHERE id = :log_id"),
        {"log_id": log.id}
    )
    db_session.commit()

    result = CaseService.verify_case_audit_chain(db_session, case.id)
    assert result["chain_valid"] is False
    assert result["tampered_entry_id"] == log.id
    assert "tampering detected" in result["error"]


def test_audit_timestamp_tampering_fails_closed(db_session):
    """Verifies that altering timestamp in an audit entry fails closed."""
    case = Case(
        case_number="CASE-TAMPER-TIME-01",
        title="Time Tamper Test",
        examiner_name="Detective Time",
        description="Time test",
    )
    db_session.add(case)
    db_session.commit()
    db_session.refresh(case)

    log = CaseService.log_audit(
        db=db_session,
        case_id=case.id,
        action="TIME_CHECK",
        actor="Officer Time",
        description="Timestamped event.",
    )

    # Alter timestamp to past year
    db_session.execute(text("DROP TRIGGER IF EXISTS prevent_audit_log_update"))
    db_session.execute(
        text("UPDATE audit_logs SET timestamp = '2020-01-01 00:00:00.000000' WHERE id = :log_id"),
        {"log_id": log.id}
    )
    db_session.commit()

    result = CaseService.verify_case_audit_chain(db_session, case.id)
    assert result["chain_valid"] is False
    assert result["tampered_entry_id"] == log.id


def test_audit_record_hash_tampering_fails_closed(db_session):
    """Verifies that modifying record_hash triggers an invalid cryptographic signature failure."""
    case = Case(
        case_number="CASE-TAMPER-HASH-01",
        title="Record Hash Tamper Test",
        examiner_name="Detective Hash",
        description="Hash test",
    )
    db_session.add(case)
    db_session.commit()
    db_session.refresh(case)

    log = CaseService.log_audit(
        db=db_session,
        case_id=case.id,
        action="HASH_CHECK",
        actor="Officer Hash",
        description="Hash check event.",
    )

    fake_hash = "0" * 64
    db_session.execute(text("DROP TRIGGER IF EXISTS prevent_audit_log_update"))
    db_session.execute(
        text("UPDATE audit_logs SET record_hash = :fake_hash WHERE id = :log_id"),
        {"fake_hash": fake_hash, "log_id": log.id}
    )
    db_session.commit()

    result = CaseService.verify_case_audit_chain(db_session, case.id)
    assert result["chain_valid"] is False
    assert result["tampered_entry_id"] == log.id


def test_audit_previous_log_hash_tampering_fails_closed(db_session):
    """Verifies that altering previous_log_hash breaks the chain and is detected."""
    case = Case(
        case_number="CASE-TAMPER-PREV-01",
        title="Prev Hash Tamper Test",
        examiner_name="Detective Prev",
        description="Prev hash test",
    )
    db_session.add(case)
    db_session.commit()
    db_session.refresh(case)

    log1 = CaseService.log_audit(db=db_session, case_id=case.id, action="STEP_1", actor="Officer", description="Step 1")
    log2 = CaseService.log_audit(db=db_session, case_id=case.id, action="STEP_2", actor="Officer", description="Step 2")

    # Alter previous_log_hash on log2
    db_session.execute(text("DROP TRIGGER IF EXISTS prevent_audit_log_update"))
    db_session.execute(
        text("UPDATE audit_logs SET previous_log_hash = :broken WHERE id = :log_id"),
        {"broken": "f" * 64, "log_id": log2.id}
    )
    db_session.commit()

    result = CaseService.verify_case_audit_chain(db_session, case.id)
    assert result["chain_valid"] is False
    assert result["tampered_entry_id"] == log2.id
    assert "Hash chain broken" in result["error"]


def test_audit_sequence_gap_or_deletion_fails_closed(db_session):
    """Verifies that deleting an intermediate log entry creates a sequence gap and fails closed."""
    case = Case(
        case_number="CASE-GAP-01",
        title="Sequence Gap Test",
        examiner_name="Detective Gap",
        description="Gap test",
    )
    db_session.add(case)
    db_session.commit()
    db_session.refresh(case)

    log1 = CaseService.log_audit(db=db_session, case_id=case.id, action="SEQ_1", actor="Officer", description="Seq 1")
    log2 = CaseService.log_audit(db=db_session, case_id=case.id, action="SEQ_2", actor="Officer", description="Seq 2")
    log3 = CaseService.log_audit(db=db_session, case_id=case.id, action="SEQ_3", actor="Officer", description="Seq 3")

    # Delete log2
    db_session.execute(text("DROP TRIGGER IF EXISTS prevent_audit_log_delete"))
    db_session.execute(text("DELETE FROM audit_logs WHERE id = :log_id"), {"log_id": log2.id})
    db_session.commit()

    result = CaseService.verify_case_audit_chain(db_session, case.id)
    assert result["chain_valid"] is False
    assert result["tampered_entry_id"] == log3.id
    assert "Sequence number mismatch" in result["error"]


def test_audit_genesis_semantics_enforced(db_session):
    """Verifies that genesis entry must have sequence 1 and previous_log_hash as None."""
    case = Case(
        case_number="CASE-GENESIS-01",
        title="Genesis Test",
        examiner_name="Detective Genesis",
        description="Genesis test",
    )
    db_session.add(case)
    db_session.commit()
    db_session.refresh(case)

    log1 = CaseService.log_audit(db=db_session, case_id=case.id, action="GENESIS_ACTION", actor="Officer", description="First")

    # Tamper with genesis previous_log_hash to non-None
    db_session.execute(text("DROP TRIGGER IF EXISTS prevent_audit_log_update"))
    db_session.execute(
        text("UPDATE audit_logs SET previous_log_hash = 'non_null_hash' WHERE id = :log_id"),
        {"log_id": log1.id}
    )
    db_session.commit()

    result = CaseService.verify_case_audit_chain(db_session, case.id)
    assert result["chain_valid"] is False
    assert result["tampered_entry_id"] == log1.id
    assert "Genesis entry must have null previous_log_hash" in result["error"]

    # Test genesis sequence_number != 1
    case2 = Case(
        case_number="CASE-GENESIS-02",
        title="Genesis Seq Test",
        examiner_name="Detective Genesis",
        description="Genesis seq test",
    )
    db_session.add(case2)
    db_session.commit()
    db_session.refresh(case2)

    log_c2 = CaseService.log_audit(db=db_session, case_id=case2.id, action="GENESIS_ACTION", actor="Officer", description="First")
    log_c2_id = log_c2.id
    db_session.execute(text("DROP TRIGGER IF EXISTS prevent_audit_log_update"))
    db_session.execute(
        text("UPDATE audit_logs SET sequence_number = 2 WHERE id = :log_id"),
        {"log_id": log_c2_id}
    )
    db_session.commit()
    db_session.expire_all()

    result2 = CaseService.verify_case_audit_chain(db_session, case2.id)
    assert result2["chain_valid"] is False
    assert result2["tampered_entry_id"] == log_c2_id
    assert "Genesis entry must have sequence number 1" in result2["error"]


def test_audit_metadata_tampering_fails_closed(db_session):
    """Verifies that altering metadata JSON in an audit entry is detected."""
    case = Case(
        case_number="CASE-META-TAMPER-01",
        title="Metadata Tamper Test",
        examiner_name="Detective Meta",
        description="Meta test",
    )
    db_session.add(case)
    db_session.commit()
    db_session.refresh(case)

    log = CaseService.log_audit(
        db=db_session,
        case_id=case.id,
        action="META_EVENT",
        actor="Officer",
        description="Event with metadata",
        metadata_json={"device_serial": "DVR-8849-XYZ", "channels": 4},
    )

    # Tamper with metadata JSON directly
    db_session.execute(text("DROP TRIGGER IF EXISTS prevent_audit_log_update"))
    db_session.execute(
        text("UPDATE audit_logs SET metadata_json = :tampered WHERE id = :log_id"),
        {"tampered": '{"device_serial": "DVR-FORGED-999", "channels": 99}', "log_id": log.id}
    )
    db_session.commit()

    result = CaseService.verify_case_audit_chain(db_session, case.id)
    assert result["chain_valid"] is False
    assert result["tampered_entry_id"] == log.id


# ─── Merkle Proof Verification Tests ─────────────────────────────

def test_merkle_tree_valid_proofs_even_and_odd_sizes():
    """Verifies that Merkle proofs generated by the system validate correctly across even and odd tree sizes."""
    sizes = [1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 25, 33, 64, 65]
    for n in sizes:
        blocks = [(f"BLOCK_{i:04d}_".encode("utf-8") * 400)[:4096] for i in range(n)]
        data = b"".join(blocks)
        stream = io.BytesIO(data)
        tree = build_merkle_tree_from_stream(stream, len(data), block_size=4096)

        assert tree.total_blocks == n
        expected_depth = 0 if n == 1 else math.ceil(math.log2(n))

        for idx in range(n):
            proof = tree.get_proof(idx)
            assert proof.block_index == idx
            assert len(proof.audit_path) == expected_depth
            assert verify_inclusion_proof(blocks[idx], proof) is True
            assert verify_hash_inclusion_proof(proof) is True


def test_merkle_empty_or_trivial_proof_rejected():
    """Verifies that empty/trivial proofs for multi-block trees are strictly rejected."""
    # Multi-block tree
    blocks = [b"A" * 4096, b"B" * 4096, b"C" * 4096]
    stream = io.BytesIO(b"".join(blocks))
    tree = build_merkle_tree_from_stream(stream, 4096 * 3, block_size=4096)

    # Attacker tries to pass an empty audit path claiming block 0 is the root
    bogus_proof = MerkleInclusionProof(
        block_index=0,
        block_offset_bytes=0,
        block_sha256=sha256_hash(blocks[0]),
        merkle_root=sha256_hash(blocks[0]),  # Sets root equal to leaf
        audit_path=[],  # Trivial empty path
        total_blocks=3,
    )

    # Must reject
    assert verify_inclusion_proof(blocks[0], bogus_proof) is False
    assert verify_hash_inclusion_proof(bogus_proof) is False


def test_merkle_out_of_range_block_index_rejected():
    """Verifies that negative or out-of-bounds block indices or invalid total_blocks are rejected."""
    tree = build_merkle_tree_from_stream(io.BytesIO(b"A" * 4096 * 4), 4096 * 4, block_size=4096)
    valid_proof = tree.get_proof(0)

    # Negative index
    bad_proof_neg = MerkleInclusionProof(
        block_index=-1,
        block_offset_bytes=0,
        block_sha256=valid_proof.block_sha256,
        merkle_root=valid_proof.merkle_root,
        audit_path=valid_proof.audit_path,
        total_blocks=4,
    )
    assert verify_hash_inclusion_proof(bad_proof_neg) is False

    # Out of bounds index
    bad_proof_oob = MerkleInclusionProof(
        block_index=4,
        block_offset_bytes=0,
        block_sha256=valid_proof.block_sha256,
        merkle_root=valid_proof.merkle_root,
        audit_path=valid_proof.audit_path,
        total_blocks=4,
    )
    assert verify_hash_inclusion_proof(bad_proof_oob) is False

    # Zero total_blocks
    bad_proof_zero = MerkleInclusionProof(
        block_index=0,
        block_offset_bytes=0,
        block_sha256=valid_proof.block_sha256,
        merkle_root=valid_proof.merkle_root,
        audit_path=valid_proof.audit_path,
        total_blocks=0,
    )
    assert verify_hash_inclusion_proof(bad_proof_zero) is False

    # Negative total_blocks
    bad_proof_neg_blocks = MerkleInclusionProof(
        block_index=0,
        block_offset_bytes=0,
        block_sha256=valid_proof.block_sha256,
        merkle_root=valid_proof.merkle_root,
        audit_path=valid_proof.audit_path,
        total_blocks=-5,
    )
    assert verify_hash_inclusion_proof(bad_proof_neg_blocks) is False


def test_merkle_invalid_proof_path_structure_rejected():
    """Verifies that invalid proof path structures (non-dict steps, invalid position strings, depth mismatch) are rejected."""
    tree = build_merkle_tree_from_stream(io.BytesIO(b"A" * 4096 * 4), 4096 * 4, block_size=4096)
    valid_proof = tree.get_proof(0)

    # 1. Non-dict step in path
    bad_nondict = MerkleInclusionProof(
        block_index=0,
        block_offset_bytes=0,
        block_sha256=valid_proof.block_sha256,
        merkle_root=valid_proof.merkle_root,
        audit_path=["not_a_dict", valid_proof.audit_path[1]],
        total_blocks=4,
    )
    assert verify_hash_inclusion_proof(bad_nondict) is False

    # 2. Invalid position keyword (e.g. "center")
    bad_pos = MerkleInclusionProof(
        block_index=0,
        block_offset_bytes=0,
        block_sha256=valid_proof.block_sha256,
        merkle_root=valid_proof.merkle_root,
        audit_path=[{"position": "center", "hash": valid_proof.audit_path[0]["hash"]}, valid_proof.audit_path[1]],
        total_blocks=4,
    )
    assert verify_hash_inclusion_proof(bad_pos) is False

    # 3. Path length mismatch (path too short: 1 step instead of 2)
    bad_short = MerkleInclusionProof(
        block_index=0,
        block_offset_bytes=0,
        block_sha256=valid_proof.block_sha256,
        merkle_root=valid_proof.merkle_root,
        audit_path=[valid_proof.audit_path[0]],
        total_blocks=4,
    )
    assert verify_hash_inclusion_proof(bad_short) is False

    # 4. Path length mismatch (path too long: 3 steps instead of 2)
    bad_long = MerkleInclusionProof(
        block_index=0,
        block_offset_bytes=0,
        block_sha256=valid_proof.block_sha256,
        merkle_root=valid_proof.merkle_root,
        audit_path=valid_proof.audit_path + [valid_proof.audit_path[0]],
        total_blocks=4,
    )
    assert verify_hash_inclusion_proof(bad_long) is False


def test_merkle_invalid_hash_values_rejected():
    """Verifies that non-hex or improperly sized hashes in proofs are rejected."""
    tree = build_merkle_tree_from_stream(io.BytesIO(b"A" * 4096 * 4), 4096 * 4, block_size=4096)
    valid_proof = tree.get_proof(1)

    # Invalid block_sha256
    bad_block_hash = MerkleInclusionProof(
        block_index=1,
        block_offset_bytes=4096,
        block_sha256="not_a_valid_64_character_hex_hash",
        merkle_root=valid_proof.merkle_root,
        audit_path=valid_proof.audit_path,
        total_blocks=4,
    )
    assert verify_hash_inclusion_proof(bad_block_hash) is False

    # Invalid merkle_root
    bad_root = MerkleInclusionProof(
        block_index=1,
        block_offset_bytes=4096,
        block_sha256=valid_proof.block_sha256,
        merkle_root="zzzz" * 16,  # 'z' is not hex
        audit_path=valid_proof.audit_path,
        total_blocks=4,
    )
    assert verify_hash_inclusion_proof(bad_root) is False

    # Invalid sibling hash in audit path
    bad_path = [
        {"position": valid_proof.audit_path[0]["position"], "hash": "bad_sibling_hex"},
        valid_proof.audit_path[1]
    ]
    bad_sibling = MerkleInclusionProof(
        block_index=1,
        block_offset_bytes=4096,
        block_sha256=valid_proof.block_sha256,
        merkle_root=valid_proof.merkle_root,
        audit_path=bad_path,
        total_blocks=4,
    )
    assert verify_hash_inclusion_proof(bad_sibling) is False


def test_merkle_sibling_direction_mismatch_rejected():
    """Verifies that inverted or fraudulent sibling directions are rejected."""
    tree = build_merkle_tree_from_stream(io.BytesIO(b"A" * 4096 * 4), 4096 * 4, block_size=4096)
    valid_proof = tree.get_proof(1)

    # Sibling for step 0 should be "left" since index 1 is right child (1 % 2 == 1).
    # Invert to "right":
    inverted_path = [
        {"position": "right", "hash": valid_proof.audit_path[0]["hash"]},
        valid_proof.audit_path[1],
    ]
    inverted_proof = MerkleInclusionProof(
        block_index=1,
        block_offset_bytes=4096,
        block_sha256=valid_proof.block_sha256,
        merkle_root=valid_proof.merkle_root,
        audit_path=inverted_path,
        total_blocks=4,
    )
    assert verify_hash_inclusion_proof(inverted_proof) is False


def test_merkle_tampered_sibling_hash_fails_verification():
    """Verifies that altering a sibling hash causes verification to fail."""
    tree = build_merkle_tree_from_stream(io.BytesIO(b"A" * 4096 * 4), 4096 * 4, block_size=4096)
    valid_proof = tree.get_proof(0)

    # Flip characters in sibling hash
    tampered_hash = "f" * 64 if valid_proof.audit_path[0]["hash"] != "f" * 64 else "e" * 64
    tampered_path = [
        {"position": valid_proof.audit_path[0]["position"], "hash": tampered_hash},
        valid_proof.audit_path[1],
    ]
    tampered_proof = MerkleInclusionProof(
        block_index=0,
        block_offset_bytes=0,
        block_sha256=valid_proof.block_sha256,
        merkle_root=valid_proof.merkle_root,
        audit_path=tampered_path,
        total_blocks=4,
    )
    assert verify_hash_inclusion_proof(tampered_proof) is False


# ─── RBAC & Authorization Tests ───────────────────────────────────

def test_rbac_audit_and_integrity_endpoints_401_and_403(unauthed_client, reviewer_client):
    """Verifies that audit and integrity routes return 401 for unauthenticated and 403 for unauthorized roles."""
    # 1. Unauthenticated requests must return 401
    res_unauth1 = unauthed_client.get("/api/v1/cases/1/audit-logs")
    assert res_unauth1.status_code == 401

    res_unauth2 = unauthed_client.get("/api/v1/cases/1/audit-logs/verify-chain")
    assert res_unauth2.status_code == 401

    res_unauth3 = unauthed_client.post("/api/v1/integrity/verify-merkle-proof", json={
        "merkle_root": "0" * 64,
        "total_blocks": 1,
        "block_index": 0,
        "block_sha256": "0" * 64,
        "audit_path": [],
    })
    assert res_unauth3.status_code == 401

    # 2. Authenticated user with REVIEWER role (has CASE_READ, EVIDENCE_READ, but NO AUDIT_READ or EVIDENCE_VERIFY)
    res_forbidden1 = reviewer_client.get("/api/v1/cases/1/audit-logs")
    assert res_forbidden1.status_code == 403

    res_forbidden2 = reviewer_client.get("/api/v1/cases/1/audit-logs/verify-chain")
    assert res_forbidden2.status_code == 403

    res_forbidden3 = reviewer_client.post("/api/v1/integrity/verify-merkle-proof", json={
        "merkle_root": "0" * 64,
        "total_blocks": 1,
        "block_index": 0,
        "block_sha256": "0" * 64,
        "audit_path": [],
    })
    assert res_forbidden3.status_code == 403


# ─── HMAC Secret Non-Exposure & Fail Closed Tests ─────────────────

def test_hmac_secret_non_exposure_and_fail_closed(monkeypatch):
    """Verifies that HMAC operations fail closed when secrets are missing and never leak secret values."""
    # 1. Clear AUDIT_HMAC_SECRET
    monkeypatch.delenv("AUDIT_HMAC_SECRET", raising=False)
    from app.core.config import settings
    monkeypatch.setattr(settings, "AUDIT_HMAC_SECRET", None)

    with pytest.raises(SecuritySecretError) as exc_info:
        sign_audit_record("dummy_record_hash_test")
    assert "Audit HMAC key is missing" in str(exc_info.value)
    # Ensure no secret value appears in the error message
    assert "forensic" not in str(exc_info.value).lower()

    # 2. Clear EVIDENCE_HMAC_SECRET
    monkeypatch.delenv("EVIDENCE_HMAC_SECRET", raising=False)
    monkeypatch.setattr(settings, "EVIDENCE_HMAC_SECRET", None)

    with pytest.raises(SecuritySecretError) as exc_info2:
        compute_metadata_hmac({"test": "value"})
    assert "Evidence HMAC key is missing" in str(exc_info2.value)
    assert "forensic" not in str(exc_info2.value).lower()
