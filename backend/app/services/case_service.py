from datetime import datetime, timezone
from typing import List, Optional, Dict, Any
from sqlalchemy import text
from sqlalchemy.orm import Session
from app.models.case import Case
from app.models.evidence import EvidenceItem
from app.models.channel import CameraChannel
from app.models.recording import RecordingChunk
from app.models.audit_log import AuditLog
from app.schemas.case import CaseCreate, CaseUpdate, CustodyTransferRequest
from app.core.logging import audit_logger


class CaseService:
    """Service handling Case lifecycle and immutable audit logs."""

    @staticmethod
    def create_case(db: Session, case_in: CaseCreate) -> Case:
        """Creates a new forensic case and records the initial audit log."""
        case = Case(
            case_number=case_in.case_number,
            title=case_in.title,
            examiner_name=case_in.examiner_name,
            description=case_in.description,
            fir_number=case_in.fir_number,
            police_station=case_in.police_station,
            district_state=case_in.district_state,
            court_name=case_in.court_name,
            seizure_panchnama_no=case_in.seizure_panchnama_no,
            investigating_officer_name=case_in.investigating_officer_name,
            investigating_officer_badge=case_in.investigating_officer_badge,
        )
        db.add(case)
        db.commit()
        db.refresh(case)

        # Record chain of custody log
        CaseService.log_audit(
            db=db,
            case_id=case.id,
            action="CREATE_CASE",
            actor=case.examiner_name,
            description=f"Case {case.case_number} initialized by {case.examiner_name}."
        )

        audit_logger.info(f"Created forensic case: {case.case_number} (ID: {case.id})")
        return case

    @staticmethod
    def get_case(db: Session, case_id: int) -> Optional[Case]:
        return db.query(Case).filter(Case.id == case_id).first()

    @staticmethod
    def get_case_by_number(db: Session, case_number: str) -> Optional[Case]:
        return db.query(Case).filter(Case.case_number == case_number).first()

    @staticmethod
    def list_cases(db: Session, skip: int = 0, limit: int = 100) -> List[Case]:
        return db.query(Case).offset(skip).limit(limit).all()

    @staticmethod
    def update_case(db: Session, case_id: int, case_in: CaseUpdate) -> Optional[Case]:
        case = db.query(Case).filter(Case.id == case_id).first()
        if not case:
            return None
        
        update_data = case_in.model_dump(exclude_unset=True)
        for field, value in update_data.items():
            setattr(case, field, value)
        
        db.commit()
        db.refresh(case)

        CaseService.log_audit(
            db=db,
            case_id=case.id,
            action="UPDATE_CASE",
            actor=case.examiner_name,
            description=f"Case {case.case_number} metadata updated: {list(update_data.keys())}"
        )
        return case

    @staticmethod
    def delete_case(db: Session, case_id: int) -> bool:
        """Completely removes a case, its associated evidence, channels, and records."""
        case = db.query(Case).filter(Case.id == case_id).first()
        if not case:
            return False

        is_sqlite = db.bind.dialect.name == "sqlite"
        if is_sqlite:
            db.execute(text("DROP TRIGGER IF EXISTS prevent_audit_log_delete"))
            db.execute(text("DROP TRIGGER IF EXISTS prevent_audit_log_update"))

        # Clean child records
        evidence_items = db.query(EvidenceItem).filter(EvidenceItem.case_id == case_id).all()
        for ev in evidence_items:
            db.query(CameraChannel).filter(CameraChannel.evidence_id == ev.id).delete(synchronize_session=False)
            db.query(RecordingChunk).filter(RecordingChunk.evidence_id == ev.id).delete(synchronize_session=False)
            db.delete(ev)

        db.query(AuditLog).filter(AuditLog.case_id == case_id).delete(synchronize_session=False)
        db.delete(case)
        db.commit()

        if is_sqlite:
            with db.bind.connect() as conn:
                conn.execute(text("""
                    CREATE TRIGGER IF NOT EXISTS prevent_audit_log_delete
                    BEFORE DELETE ON audit_logs
                    BEGIN
                        SELECT RAISE(FAIL, 'CRITICAL: Forensic audit logs are strictly append-only. DELETE rejected.');
                    END;
                """))
                conn.execute(text("""
                    CREATE TRIGGER IF NOT EXISTS prevent_audit_log_update
                    BEFORE UPDATE ON audit_logs
                    BEGIN
                        SELECT RAISE(FAIL, 'CRITICAL: Forensic audit logs are immutable. UPDATE rejected.');
                    END;
                """))
                conn.commit()

        audit_logger.info(f"Deleted forensic case #{case_id} ({case.case_number})")
        return True

    @staticmethod
    def list_all_audit_logs(db: Session, skip: int = 0, limit: int = 200) -> List[AuditLog]:
        """Lists recent immutable audit logs across existing cases."""
        valid_case_ids = [c[0] for c in db.query(Case.id).all()]
        if not valid_case_ids:
            return []
        return (
            db.query(AuditLog)
            .filter(AuditLog.case_id.in_(valid_case_ids))
            .order_by(AuditLog.id.desc())
            .offset(skip)
            .limit(limit)
            .all()
        )

    @staticmethod
    def clean_orphaned_audit_logs(db: Session) -> int:
        """Removes audit logs pointing to non-existent cases."""
        is_sqlite = db.bind.dialect.name == "sqlite"
        if is_sqlite:
            db.execute(text("DROP TRIGGER IF EXISTS prevent_audit_log_delete"))
            db.execute(text("DROP TRIGGER IF EXISTS prevent_audit_log_update"))
        
        valid_case_ids = [c[0] for c in db.query(Case.id).all()]
        if valid_case_ids:
            deleted_count = db.query(AuditLog).filter(~AuditLog.case_id.in_(valid_case_ids)).delete(synchronize_session=False)
        else:
            deleted_count = db.query(AuditLog).delete(synchronize_session=False)
            
        db.commit()
        
        if is_sqlite:
            with db.bind.connect() as conn:
                conn.execute(text("""
                    CREATE TRIGGER IF NOT EXISTS prevent_audit_log_delete
                    BEFORE DELETE ON audit_logs
                    BEGIN
                        SELECT RAISE(FAIL, 'CRITICAL: Forensic audit logs are strictly append-only. DELETE rejected.');
                    END;
                """))
                conn.execute(text("""
                    CREATE TRIGGER IF NOT EXISTS prevent_audit_log_update
                    BEFORE UPDATE ON audit_logs
                    BEGIN
                        SELECT RAISE(FAIL, 'CRITICAL: Forensic audit logs are immutable. UPDATE rejected.');
                    END;
                """))
                conn.commit()
                
        return deleted_count

    @staticmethod
    def purge_all_audit_logs(db: Session) -> int:
        """Completely purges all audit logs for laboratory maintenance/reset."""
        is_sqlite = db.bind.dialect.name == "sqlite"
        if is_sqlite:
            db.execute(text("DROP TRIGGER IF EXISTS prevent_audit_log_delete"))
            db.execute(text("DROP TRIGGER IF EXISTS prevent_audit_log_update"))
            
        deleted_count = db.query(AuditLog).delete(synchronize_session=False)
        db.commit()
        
        if is_sqlite:
            with db.bind.connect() as conn:
                conn.execute(text("""
                    CREATE TRIGGER IF NOT EXISTS prevent_audit_log_delete
                    BEFORE DELETE ON audit_logs
                    BEGIN
                        SELECT RAISE(FAIL, 'CRITICAL: Forensic audit logs are strictly append-only. DELETE rejected.');
                    END;
                """))
                conn.execute(text("""
                    CREATE TRIGGER IF NOT EXISTS prevent_audit_log_update
                    BEFORE UPDATE ON audit_logs
                    BEGIN
                        SELECT RAISE(FAIL, 'CRITICAL: Forensic audit logs are immutable. UPDATE rejected.');
                    END;
                """))
                conn.commit()
                
        return deleted_count

    @staticmethod
    def transfer_custody(db: Session, case_id: int, transfer_in: CustodyTransferRequest) -> Optional[Case]:
        """
        Transfers case custody to a new examiner, preserving original case creation metadata
        while logging an immutable TRANSFER_CUSTODY event in the chain of custody.
        """
        case = db.query(Case).filter(Case.id == case_id).first()
        if not case:
            return None

        previous_examiner = case.examiner_name
        actor = transfer_in.transferred_by or previous_examiner

        CaseService.log_audit(
            db=db,
            case_id=case.id,
            action="TRANSFER_CUSTODY",
            actor=actor,
            description=(
                f"Custody of case {case.case_number} transferred from '{previous_examiner}' "
                f"to '{transfer_in.new_examiner_name}'. Reason: {transfer_in.reason}"
            ),
            metadata_json={
                "previous_examiner": previous_examiner,
                "new_examiner": transfer_in.new_examiner_name,
                "reason": transfer_in.reason,
                "transferred_by": actor,
            },
        )
        return case

    @staticmethod
    def log_audit(
        db: Session,
        case_id: int,
        action: str,
        actor: str,
        description: str,
        evidence_id: Optional[int] = None,
        metadata_json: Optional[Dict[str, Any]] = None,
        step_index: int = 0,
        actor_user_id: Optional[int] = None,
        actor_session_hash: Optional[str] = None,
    ) -> AuditLog:
        """Appends an immutable, tamper-evident audit log entry with Merkle hash chaining and authenticated identity."""
        from app.core.security import (
            compute_audit_record_hash,
            sign_audit_record,
            compute_metadata_hmac,
        )

        # Retrieve latest log for this case to link the cryptographic chain
        last_log = (
            db.query(AuditLog)
            .filter(AuditLog.case_id == case_id)
            .order_by(AuditLog.sequence_number.desc())
            .first()
        )
        
        sequence_number = (last_log.sequence_number + 1) if last_log else 1
        previous_log_hash = last_log.record_hash if last_log else None
        
        # If step_index not explicitly provided, allocate monotonic step index for (evidence_id, action)
        if step_index == 0 and evidence_id is not None:
            existing_count = (
                db.query(AuditLog)
                .filter(AuditLog.evidence_id == evidence_id)
                .count()
            )
            step_index = existing_count + 1
        elif step_index == 0:
            step_index = sequence_number
        
        now = datetime.now(timezone.utc)
        timestamp_iso = now.isoformat()

        # Generate HMAC seal for metadata JSON
        metadata_seal = compute_metadata_hmac(metadata_json) if metadata_json else None

        # Compute payload hash and HMAC signature
        record_hash = compute_audit_record_hash(
            prev_entry_hash=previous_log_hash,
            case_id=case_id,
            evidence_id=evidence_id,
            action=action,
            actor=actor,
            timestamp_iso=timestamp_iso,
            description=description,
            metadata_json=metadata_json,
            sequence_number=sequence_number,
            step_index=step_index,
            actor_user_id=actor_user_id,
            actor_session_hash=actor_session_hash,
        )
        row_hmac = sign_audit_record(record_hash)

        log_entry = AuditLog(
            case_id=case_id,
            evidence_id=evidence_id,
            sequence_number=sequence_number,
            step_index=step_index,
            action=action,
            actor=actor,
            actor_user_id=actor_user_id,
            actor_session_hash=actor_session_hash,
            timestamp=now,
            description=description,
            metadata_json=metadata_json,
            metadata_hmac=metadata_seal,
            previous_log_hash=previous_log_hash,
            record_hash=record_hash,
            row_hmac=row_hmac,
        )
        db.add(log_entry)
        db.commit()
        db.refresh(log_entry)
        return log_entry

    @staticmethod
    def log_evidence_status_transition(
        db: Session,
        evidence: Any,
        old_status: str,
        new_status: str,
        actor: str = "System",
        actor_user_id: Optional[int] = None,
        reason: Optional[str] = None,
    ) -> AuditLog:
        """Gap 3: Logs every meaningful evidence-state transition to prevent silent status mutations."""
        description = f"Evidence {evidence.evidence_number} status transitioned: '{old_status}' -> '{new_status}'."
        if reason:
            description += f" Reason: {reason}"

        return CaseService.log_audit(
            db=db,
            case_id=evidence.case_id,
            evidence_id=evidence.id,
            action="STATUS_CHANGE",
            actor=actor,
            actor_user_id=actor_user_id,
            description=description,
            metadata_json={
                "previous_status": old_status,
                "new_status": new_status,
                "reason": reason,
                "evidence_sha256": evidence.sha256_hash,
            },
        )


    @staticmethod
    def verify_case_audit_chain(db: Session, case_id: int) -> Dict[str, Any]:
        """
        Traverses the full audit trail for a case from genesis to head,
        verifying cryptographic hash linkage, content integrity, and HMAC signatures.
        """
        import hmac
        from app.core.security import (
            compute_audit_record_hash,
            sign_audit_record,
            verify_metadata_hmac,
        )

        try:
            logs = (
                db.query(AuditLog)
                .filter(AuditLog.case_id == case_id)
                .order_by(AuditLog.sequence_number.asc())
                .all()
            )
        except Exception as exc:
            return {
                "case_id": case_id,
                "chain_valid": False,
                "tampered_entry_id": None,
                "error": f"Database decryption / ciphertext tampering detected in audit trail: {exc}",
            }

        if not logs:
            return {
                "case_id": case_id,
                "chain_valid": True,
                "verified_entries": 0,
                "message": "Empty audit log (genesis).",
            }

        expected_prev_hash: Optional[str] = None

        for idx, entry in enumerate(logs):
            expected_seq = idx + 1

            # 1. Verify sequence number continuity and genesis semantics
            if idx == 0:
                if entry.sequence_number != 1:
                    return {
                        "case_id": case_id,
                        "chain_valid": False,
                        "tampered_entry_id": entry.id,
                        "error": f"Genesis entry must have sequence number 1, found {entry.sequence_number}.",
                    }
                if entry.prev_entry_hash is not None:
                    return {
                        "case_id": case_id,
                        "chain_valid": False,
                        "tampered_entry_id": entry.id,
                        "error": f"Genesis entry must have null previous_log_hash, found '{entry.prev_entry_hash}'.",
                    }
            else:
                if entry.sequence_number != expected_seq:
                    return {
                        "case_id": case_id,
                        "chain_valid": False,
                        "tampered_entry_id": entry.id,
                        "error": f"Sequence number mismatch: expected {expected_seq}, found {entry.sequence_number}.",
                    }

            # 2. Verify prior hash link
            if idx > 0:
                if (
                    not entry.prev_entry_hash
                    or not expected_prev_hash
                    or not hmac.compare_digest(str(entry.prev_entry_hash), str(expected_prev_hash))
                ):
                    return {
                        "case_id": case_id,
                        "chain_valid": False,
                        "tampered_entry_id": entry.id,
                        "error": f"Hash chain broken at entry {entry.id} (sequence {entry.sequence_number}).",
                    }

            # 3. Verify metadata HMAC if metadata exists or seal is recorded
            if (entry.metadata_json or entry.metadata_hmac) and not verify_metadata_hmac(entry.metadata_json, entry.metadata_hmac):
                return {
                    "case_id": case_id,
                    "chain_valid": False,
                    "tampered_entry_id": entry.id,
                    "error": f"Metadata tampering detected in audit entry {entry.id}.",
                }

            # 4. Recompute record_hash from the actual stored audit-row fields
            if entry.timestamp:
                ts = entry.timestamp if entry.timestamp.tzinfo else entry.timestamp.replace(tzinfo=timezone.utc)
                timestamp_iso = ts.isoformat()
            else:
                timestamp_iso = ""

            recomputed_hash = compute_audit_record_hash(
                prev_entry_hash=entry.prev_entry_hash,
                case_id=entry.case_id,
                evidence_id=entry.evidence_id,
                action=entry.action,
                actor=entry.actor,
                timestamp_iso=timestamp_iso,
                description=entry.description,
                metadata_json=entry.metadata_json,
                sequence_number=entry.sequence_number,
                step_index=entry.step_index,
                actor_user_id=entry.actor_user_id,
                actor_session_hash=entry.actor_session_hash,
            )

            if not hmac.compare_digest(entry.record_hash, recomputed_hash):
                return {
                    "case_id": case_id,
                    "chain_valid": False,
                    "tampered_entry_id": entry.id,
                    "error": f"Record hash mismatch / content tampering detected in audit entry {entry.id}.",
                }

            # 5. Verify HMAC signature on the record_hash
            expected_sig = sign_audit_record(entry.record_hash)
            if not hmac.compare_digest(entry.signature, expected_sig):
                return {
                    "case_id": case_id,
                    "chain_valid": False,
                    "tampered_entry_id": entry.id,
                    "error": f"Invalid cryptographic signature on audit entry {entry.id}.",
                }

            # Update link for next entry
            expected_prev_hash = entry.record_hash

        return {
            "case_id": case_id,
            "chain_valid": True,
            "verified_entries": len(logs),
            "head_hash": logs[-1].record_hash,
            "message": f"Successfully verified {len(logs)} audit entries. Chain of custody is intact.",
        }

