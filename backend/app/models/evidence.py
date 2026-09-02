from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, BigInteger, DateTime, ForeignKey, Boolean
from sqlalchemy.orm import relationship
from app.core.database import Base
from app.core.encryption import EncryptedText


class EvidenceItem(Base):
    """Evidence entity representing a raw disk image or ingested surveillance media."""
    __tablename__ = "evidence_items"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    evidence_number = Column(String(64), nullable=False)
    file_path = Column(String(512), nullable=False)
    file_size_bytes = Column(BigInteger, nullable=False)
    
    # Forensic Cryptographic Integrity
    md5_hash = Column(String(32), nullable=True)
    sha256_hash = Column(String(64), nullable=True)
    integrity_verified = Column(Boolean, default=False)
    
    # Format & Vendor Identification
    detected_vendor = Column(String(64), default="Unknown")
    filesystem_type = Column(String(64), default="Unknown")
    confidence_score = Column(Integer, default=0)  # 0 to 100%
    
    # Status & Metadata
    status = Column(String(32), default="INGESTED")  # INGESTED, HASHED, PARSED, ERROR
    notes = Column(EncryptedText, nullable=True)
    ingested_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    # Evidence Preservation Lifecycle
    processing_copy_path = Column(String(512), nullable=True)
    manifest_path = Column(String(512), nullable=True)
    is_read_only = Column(Boolean, default=False, nullable=False)
    preserved_at = Column(DateTime(timezone=True), nullable=True)
    deregistered_at = Column(DateTime(timezone=True), nullable=True)
    deregistration_reason = Column(EncryptedText, nullable=True)

    # Relationships
    case = relationship("Case", back_populates="evidence_items")
    channels = relationship("CameraChannel", back_populates="evidence", cascade="all, delete-orphan")
    recordings = relationship("RecordingChunk", back_populates="evidence", cascade="all, delete-orphan")
    audit_logs = relationship("AuditLog", back_populates="evidence", cascade="all, delete-orphan")

    def __repr__(self) -> str:
        return f"<EvidenceItem(evidence_number='{self.evidence_number}', vendor='{self.detected_vendor}')>"
