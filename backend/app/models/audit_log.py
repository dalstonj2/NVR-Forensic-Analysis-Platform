from datetime import datetime, timezone
from typing import Optional
from sqlalchemy import Column, Integer, String, DateTime, ForeignKey, JSON, UniqueConstraint
from sqlalchemy.orm import relationship
from app.core.database import Base
from app.core.encryption import EncryptedText


class AuditLog(Base):
    """Immutable, tamper-evident chain-of-custody and forensic action log with Merkle hash chaining."""
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    evidence_id = Column(Integer, ForeignKey("evidence_items.id", ondelete="SET NULL"), nullable=True, index=True)
    
    sequence_number = Column(Integer, nullable=False, default=1)
    step_index = Column(Integer, nullable=False, default=0)
    
    action = Column(String(64), nullable=False)  # INGEST, HASH_VERIFY, PROBE, PARSE, CARVE, EXPORT, REPORT, TRANSFER_CUSTODY, STATUS_CHANGE
    actor = Column(String(128), default="System", nullable=False)
    
    # Gap 5: Authenticated Examiner Identity Binding
    actor_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    actor_session_hash = Column(String(64), nullable=True)
    
    timestamp = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    description = Column(EncryptedText, nullable=False)
    metadata_json = Column(JSON, nullable=True)
    
    # Gaps 2 & 6: Cryptographic Chain-of-Custody & Merkle Tamper-Evidence
    metadata_hmac = Column(String(64), nullable=True)
    previous_log_hash = Column(String(64), nullable=True)
    record_hash = Column(String(64), nullable=False)
    row_hmac = Column(String(64), nullable=False)

    @property
    def prev_entry_hash(self) -> Optional[str]:
        return self.previous_log_hash

    @prev_entry_hash.setter
    def prev_entry_hash(self, value: Optional[str]):
        self.previous_log_hash = value

    @property
    def signature(self) -> str:
        return self.row_hmac

    @signature.setter
    def signature(self, value: str):
        self.row_hmac = value

    __table_args__ = (
        UniqueConstraint("evidence_id", "action", "step_index", name="uq_evidence_action_step"),
        UniqueConstraint("case_id", "sequence_number", name="uq_case_audit_seq"),
    )

    # Relationships
    case = relationship("Case", back_populates="audit_logs")
    evidence = relationship("EvidenceItem", back_populates="audit_logs")

    def __repr__(self) -> str:
        return f"<AuditLog(seq={self.sequence_number}, step={self.step_index}, action='{self.action}', hmac='{self.row_hmac[:8]}...')>"


