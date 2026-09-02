from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, DateTime
from sqlalchemy.orm import relationship
from app.core.database import Base
from app.core.encryption import EncryptedText


class Case(Base):
    """Forensic Case entity representing an investigation."""
    __tablename__ = "cases"

    id = Column(Integer, primary_key=True, index=True)
    case_number = Column(String(64), unique=True, index=True, nullable=False)
    title = Column(String(255), nullable=False)
    examiner_name = Column(String(128), nullable=False)
    description = Column(EncryptedText, nullable=True)
    
    # Statutory Indian Criminal Justice Fields (BSA 2023 / BNSS 2023)
    fir_number = Column(String(100), nullable=True, index=True)
    police_station = Column(String(200), nullable=True)
    district_state = Column(String(200), nullable=True)
    court_name = Column(String(255), nullable=True)
    seizure_panchnama_no = Column(String(100), nullable=True)
    investigating_officer_name = Column(String(200), nullable=True)
    investigating_officer_badge = Column(String(100), nullable=True)

    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))

    # Relationships
    evidence_items = relationship("EvidenceItem", back_populates="case", cascade="all, delete-orphan")
    audit_logs = relationship("AuditLog", back_populates="case", cascade="all, delete-orphan")

    def __repr__(self) -> str:
        return f"<Case(case_number='{self.case_number}', title='{self.title}')>"
