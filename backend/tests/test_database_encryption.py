"""
Forensic Database Column-Level Encryption Security Tests
Covers:
1. Four encrypted columns store ciphertext only (plaintext not stored at rest)
2. Transparent decryption upon ORM read
3. Different encryptions of the same plaintext produce distinct ciphertexts (random IV/timestamp)
4. Ciphertext tampering fails closed and raises DatabaseDecryptionError
5. Encryption failure fails closed, raises DatabaseEncryptionError, rolls back transaction, and never stores plaintext
6. Missing/empty encryption key fails closed (EncryptionKeyError)
7. Secrets and plaintexts are never exposed in logs or exception messages
"""
import os
import pytest
from datetime import datetime, timezone
from sqlalchemy import text
from sqlalchemy.exc import StatementError
from unittest.mock import patch

from app.core.config import settings
from app.core.encryption import (
    EncryptedText,
    EncryptedString,
    get_encryption_cipher,
    get_db_encryption_key,
    EncryptionError,
    EncryptionKeyError,
    DatabaseEncryptionError,
    DatabaseDecryptionError,
)
from app.models.case import Case
from app.models.evidence import EvidenceItem
from app.models.audit_log import AuditLog


def test_four_columns_plaintext_not_stored_in_database(db_session):
    """
    Validates that sensitive values across all four encrypted model fields:
    - cases.description
    - evidence_items.notes
    - evidence_items.deregistration_reason
    - audit_logs.description
    are stored strictly as Fernet ciphertext tokens ('gAAAAA...') and never as plaintext.
    """
    secret_case_desc = "CONFIDENTIAL_CASE_INVESTIGATION_NOTE_88291"
    secret_ev_notes = "CONFIDENTIAL_EVIDENCE_SOURCE_DISK_SECTOR_NOTES_3910"
    secret_dereg_reason = "STATUTORY_DEREGISTRATION_REASON_COURT_SEAL_1928"
    secret_audit_desc = "AUDIT_RECORD_TRANSFER_ACTION_HASH_84719"

    # 1. Create Case with encrypted description
    case = Case(
        case_number="CASE-ENCRYPT-SCOPE-01",
        title="Scope Verification Case",
        examiner_name="Detective Miller",
        description=secret_case_desc,
    )
    db_session.add(case)
    db_session.commit()
    db_session.refresh(case)

    # 2. Create EvidenceItem with encrypted notes and deregistration_reason
    evidence = EvidenceItem(
        case_id=case.id,
        evidence_number="EV-ENCRYPT-SCOPE-01",
        file_path="/data/sample_evidence/disk1.raw",
        file_size_bytes=1048576,
        notes=secret_ev_notes,
        deregistration_reason=secret_dereg_reason,
    )
    db_session.add(evidence)
    db_session.commit()
    db_session.refresh(evidence)

    # 3. Create AuditLog with encrypted description
    audit = AuditLog(
        case_id=case.id,
        evidence_id=evidence.id,
        sequence_number=1,
        step_index=0,
        action="INGEST",
        actor="Detective Miller",
        description=secret_audit_desc,
        record_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        row_hmac="a" * 64,
    )
    db_session.add(audit)
    db_session.commit()
    db_session.refresh(audit)

    # 4. Verify Raw SQL query on cases.description
    raw_case = db_session.execute(
        text("SELECT description FROM cases WHERE id = :cid"),
        {"cid": case.id},
    ).fetchone()
    raw_case_desc = raw_case[0]
    assert raw_case_desc.startswith("gAAAAA")
    assert secret_case_desc not in raw_case_desc

    # 5. Verify Raw SQL query on evidence_items.notes and deregistration_reason
    raw_ev = db_session.execute(
        text("SELECT notes, deregistration_reason FROM evidence_items WHERE id = :eid"),
        {"eid": evidence.id},
    ).fetchone()
    raw_notes, raw_dereg = raw_ev[0], raw_ev[1]
    assert raw_notes.startswith("gAAAAA")
    assert secret_ev_notes not in raw_notes
    assert raw_dereg.startswith("gAAAAA")
    assert secret_dereg_reason not in raw_dereg

    # 6. Verify Raw SQL query on audit_logs.description
    raw_audit = db_session.execute(
        text("SELECT description FROM audit_logs WHERE id = :aid"),
        {"aid": audit.id},
    ).fetchone()
    raw_audit_desc = raw_audit[0]
    assert raw_audit_desc.startswith("gAAAAA")
    assert secret_audit_desc not in raw_audit_desc


def test_transparent_decryption_on_read(db_session):
    """Verifies that SQLAlchemy ORM transparently decrypts fields upon retrieval."""
    case_desc = "Investigation notes with Unicode: 证据 and special chars: !@#$%^&*()_+"
    ev_notes = "Evidence line 1\nEvidence line 2\nEvidence line 3"

    case = Case(
        case_number="CASE-ENCRYPT-DECRYPT-02",
        title="Decryption Test Case",
        examiner_name="Detective Miller",
        description=case_desc,
    )
    db_session.add(case)
    db_session.commit()
    case_id = case.id

    evidence = EvidenceItem(
        case_id=case_id,
        evidence_number="EV-ENCRYPT-DECRYPT-02",
        file_path="/data/sample.raw",
        file_size_bytes=4096,
        notes=ev_notes,
        deregistration_reason=None,  # Nullable field
    )
    db_session.add(evidence)
    db_session.commit()
    ev_id = evidence.id

    # Clear session cache to force fresh database read
    db_session.expire_all()

    loaded_case = db_session.query(Case).filter(Case.id == case_id).first()
    assert loaded_case.description == case_desc

    loaded_ev = db_session.query(EvidenceItem).filter(EvidenceItem.id == ev_id).first()
    assert loaded_ev.notes == ev_notes
    assert loaded_ev.deregistration_reason is None


def test_different_encryptions_of_same_plaintext_are_distinct(db_session):
    """
    Fernet incorporates a 128-bit random IV and timestamp into each encryption operation.
    Encrypting the exact same plaintext multiple times must yield distinct ciphertexts.
    """
    secret = "IDENTICAL_SECRET_PAYLOAD_FOR_SEMANTIC_SECURITY_TEST"
    c1 = Case(
        case_number="CASE-DISTINCT-01",
        title="Distinct Ciphertext 1",
        examiner_name="Detective A",
        description=secret,
    )
    c2 = Case(
        case_number="CASE-DISTINCT-02",
        title="Distinct Ciphertext 2",
        examiner_name="Detective B",
        description=secret,
    )
    db_session.add_all([c1, c2])
    db_session.commit()

    raw1 = db_session.execute(text("SELECT description FROM cases WHERE id = :id"), {"id": c1.id}).scalar()
    raw2 = db_session.execute(text("SELECT description FROM cases WHERE id = :id"), {"id": c2.id}).scalar()

    # Ciphertexts must be different
    assert raw1 != raw2
    assert raw1.startswith("gAAAAA")
    assert raw2.startswith("gAAAAA")

    # Both must decrypt to the exact identical plaintext
    db_session.expire_all()
    assert db_session.query(Case).filter(Case.id == c1.id).first().description == secret
    assert db_session.query(Case).filter(Case.id == c2.id).first().description == secret


def test_ciphertext_tampering_fails_closed(db_session):
    """
    CRITICAL SECURITY REQUIREMENT:
    If ciphertext is tampered with (bit flip, modified HMAC tag, truncated payload),
    decryption must FAIL CLOSED and raise DatabaseDecryptionError.
    It must NEVER return the tampered ciphertext as plaintext.
    """
    case = Case(
        case_number="CASE-TAMPER-01",
        title="Tamper Detection Case",
        examiner_name="Detective Miller",
        description="HIGHLY_CONFIDENTIAL_FORENSIC_EVIDENCE_RECORD",
    )
    db_session.add(case)
    db_session.commit()
    case_id = case.id

    # Retrieve valid ciphertext from database
    orig_ct = db_session.execute(text("SELECT description FROM cases WHERE id = :id"), {"id": case_id}).scalar()
    assert orig_ct.startswith("gAAAAA")

    # Tamper with the ciphertext by mutating characters in the HMAC/payload
    tampered_ct = orig_ct[:-6] + ("A" if orig_ct[-6] != "A" else "B") + orig_ct[-5:]
    assert tampered_ct != orig_ct

    # Write tampered ciphertext directly to raw database column
    db_session.execute(
        text("UPDATE cases SET description = :tct WHERE id = :id"),
        {"tct": tampered_ct, "id": case_id},
    )
    db_session.commit()

    # Force fresh read from database; loading the tampered row must raise DatabaseDecryptionError
    db_session.expire_all()
    with pytest.raises(DatabaseDecryptionError) as exc_info:
        _ = db_session.query(Case).filter(Case.id == case_id).first()

    assert "tampering detected" in str(exc_info.value).lower() or "integrity" in str(exc_info.value).lower()


def test_encryption_failure_fails_closed_and_rolls_back(db_session):
    """
    CRITICAL SECURITY REQUIREMENT:
    If encryption fails during a database write:
    1. An exception (DatabaseEncryptionError) must be raised.
    2. The plaintext is NEVER returned or stored.
    3. The transaction is rolled back and no partial or unencrypted record is saved.
    """
    secret_note = "UNSAVED_PLAINTEXT_SENSITIVE_NOTE_MUST_NEVER_BE_STORED_12345"

    case = Case(
        case_number="CASE-FAIL-ROLLBACK-01",
        title="Rollback Test Case",
        examiner_name="Detective Miller",
        description=secret_note,
    )

    # Force cipher.encrypt to raise an exception simulating crypto failure / entropy exhaustion
    with patch("cryptography.fernet.Fernet.encrypt", side_effect=RuntimeError("Cryptographic engine failure")):
        db_session.add(case)
        with pytest.raises((DatabaseEncryptionError, StatementError)) as exc_info:
            db_session.commit()

        orig_exc = getattr(exc_info.value, "orig", exc_info.value)
        assert isinstance(orig_exc, DatabaseEncryptionError)
        assert "prevent plaintext storage" in str(orig_exc).lower()

    # Roll back the failed transaction
    db_session.rollback()

    # Verify that the case record was NOT persisted in the database
    persisted = db_session.execute(
        text("SELECT * FROM cases WHERE case_number = 'CASE-FAIL-ROLLBACK-01'")
    ).fetchall()
    assert len(persisted) == 0

    # Verify that the secret note string does not appear in any column of the cases table
    all_rows = db_session.execute(text("SELECT description FROM cases")).fetchall()
    for row in all_rows:
        if row[0]:
            assert secret_note not in row[0]


def test_missing_encryption_key_fails_safely(monkeypatch, db_session):
    """
    CRITICAL SECURITY REQUIREMENT:
    When DB_ENCRYPTION_KEY is missing, empty, or whitespace-only:
    - Calling get_encryption_cipher() raises EncryptionKeyError
    - Encryption fails closed with DatabaseEncryptionError
    - Plaintext is NEVER stored
    """
    # 1. Unset environment variable and settings
    monkeypatch.delenv("DB_ENCRYPTION_KEY", raising=False)
    monkeypatch.setattr(settings, "DB_ENCRYPTION_KEY", None)

    # Calling key derivation must fail closed with EncryptionKeyError
    with pytest.raises(EncryptionKeyError):
        get_db_encryption_key()

    with pytest.raises(EncryptionKeyError):
        get_encryption_cipher()

    # 2. Attempting to write an encrypted field must fail closed and raise DatabaseEncryptionError
    case = Case(
        case_number="CASE-NO-KEY-01",
        title="No Key Test Case",
        examiner_name="Detective Miller",
        description="SENSITIVE_DATA_NO_KEY",
    )
    db_session.add(case)
    with pytest.raises((DatabaseEncryptionError, StatementError)) as exc_info:
        db_session.commit()

    orig_exc = getattr(exc_info.value, "orig", exc_info.value)
    assert isinstance(orig_exc, DatabaseEncryptionError)

    db_session.rollback()

    # Verify nothing was written
    persisted = db_session.execute(
        text("SELECT * FROM cases WHERE case_number = 'CASE-NO-KEY-01'")
    ).fetchall()
    assert len(persisted) == 0


def test_no_plaintext_or_key_in_logs(caplog, db_session):
    """
    CRITICAL SECURITY REQUIREMENT:
    Plaintext sensitive values and actual encryption keys must never appear in log records.
    """
    key_val = get_db_encryption_key()
    assert key_val is not None
    secret_note = "SENSITIVE_TOP_SECRET_EXAMINER_MEMO_998877"

    # 1. Normal write and read
    case = Case(
        case_number="CASE-LOG-AUDIT-01",
        title="Log Audit Case",
        examiner_name="Detective Miller",
        description=secret_note,
    )
    db_session.add(case)
    db_session.commit()
    db_session.expire_all()
    _ = db_session.query(Case).filter(Case.id == case.id).first().description

    # 2. Simulated failure
    with patch("cryptography.fernet.Fernet.encrypt", side_effect=RuntimeError("Simulated encryption failure")):
        bad_case = Case(
            case_number="CASE-LOG-AUDIT-02",
            title="Log Audit Case 2",
            examiner_name="Detective Miller",
            description=secret_note,
        )
        db_session.add(bad_case)
        with pytest.raises((DatabaseEncryptionError, StatementError)):
            db_session.commit()
        db_session.rollback()

    # Assert neither the key nor the secret plaintext is present anywhere in captured logs
    log_content = caplog.text
    assert key_val not in log_content
    assert secret_note not in log_content
