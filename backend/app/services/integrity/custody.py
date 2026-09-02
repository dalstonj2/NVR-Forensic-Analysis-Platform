"""
Chain of Custody Module
Constructs and queries domain-specific forensic custody events, maintaining
an immutable, Merkle-chained tamper-evident audit record.
"""
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session
from app.models.audit_log import AuditLog
from app.services.case_service import CaseService

# Standardized chain of custody action definitions
CUSTODY_ACTIONS: Dict[str, str] = {
    "ACQUIRED": "Evidence acquired from source",
    "HASHED": "Cryptographic hash (SHA-256) calculated",
    "PRESERVED": "Original marked read-only; processing copy created",
    "PROCESSING_COPY_CREATED": "Verified processing copy created from original evidence",
    "PROCESSING_START": "Analysis processing started on copy",
    "VERIFIED": "Hash re-verified — integrity confirmed",
    "TRANSFERRED": "Custody transferred to another examiner",
    "EXPORTED": "Evidence exported for court submission",
    "DEREGISTER": "Evidence deregistered from active analysis",
}


def record_custody_event(
    db: Session,
    case_id: int,
    evidence_id: int,
    action: str,
    actor: str,
    description: Optional[str] = None,
    reason: Optional[str] = None,
    metadata: Optional[Dict[str, Any]] = None,
    metadata_json: Optional[Dict[str, Any]] = None,
    actor_user_id: Optional[int] = None,
    actor_session_hash: Optional[str] = None,
) -> AuditLog:
    """
    Records a chain-of-custody event into the immutable Merkle-chained audit log.
    
    Args:
        db: Active SQLAlchemy database session.
        case_id: ID of the parent forensic case.
        evidence_id: ID of the specific evidence item.
        action: Custody action code (e.g. 'ACQUIRED', 'HASHED', 'PRESERVED').
        actor: Identity of the examiner or system service performing the action.
        description: Optional explicit description (defaults to CUSTODY_ACTIONS mapping).
        reason: Optional rationale or context for this custody event.
        metadata: Optional dictionary of forensic metadata.
        metadata_json: Optional alias for metadata dictionary.
        actor_user_id: Optional ID of the authenticated user.
        actor_session_hash: Optional session hash of the user.
        
    Returns:
        The newly committed AuditLog instance.
    """
    event_description = description or CUSTODY_ACTIONS.get(action.upper(), CUSTODY_ACTIONS.get(action, action))
    if reason:
        event_description = f"{event_description} — {reason}"

    event_metadata = metadata_json if metadata_json is not None else (metadata or {})

    return CaseService.log_audit(
        db=db,
        case_id=case_id,
        evidence_id=evidence_id,
        action=action,
        actor=actor,
        actor_user_id=actor_user_id,
        description=event_description,
        metadata_json=event_metadata,
        actor_session_hash=actor_session_hash,
    )


def get_custody_chain(db: Session, evidence_id: int) -> List[Dict[str, Any]]:
    """
    Retrieves the complete, ordered chain-of-custody event log for an evidence item.
    
    Args:
        db: Active SQLAlchemy database session.
        evidence_id: Target evidence ID.
        
    Returns:
        List of chronological custody events with cryptographic hashes.
    """
    events = (
        db.query(AuditLog)
        .filter(AuditLog.evidence_id == evidence_id)
        .order_by(AuditLog.sequence_number.asc(), AuditLog.step_index.asc())
        .all()
    )

    return [
        {
            "id": e.id,
            "case_id": e.case_id,
            "evidence_id": e.evidence_id,
            "sequence": e.sequence_number,
            "sequence_number": e.sequence_number,
            "step_index": e.step_index,
            "action": e.action,
            "actor": e.actor,
            "actor_user_id": e.actor_user_id,
            "timestamp": e.timestamp.isoformat() if e.timestamp else None,
            "description": e.description,
            "record_hash": e.record_hash,
            "previous_hash": e.previous_log_hash,
            "previous_log_hash": e.previous_log_hash,
            "row_hmac": e.row_hmac,
            "metadata_hmac": e.metadata_hmac,
            "metadata": e.metadata_json or {},
            "metadata_json": e.metadata_json or {},
        }
        for e in events
    ]

