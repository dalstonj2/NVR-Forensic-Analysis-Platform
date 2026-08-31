from datetime import datetime, timezone
from typing import Optional
from sqlalchemy import Column, Integer, String, BigInteger, DateTime, ForeignKey, Boolean, Float
from sqlalchemy.orm import relationship
from app.core.database import Base


class RecordingChunk(Base):
    """An extracted or carved video segment/recording chunk."""
    __tablename__ = "recording_chunks"

    id = Column(Integer, primary_key=True, index=True)
    evidence_id = Column(Integer, ForeignKey("evidence_items.id", ondelete="CASCADE"), nullable=False, index=True)
    channel_id = Column(Integer, ForeignKey("camera_channels.id", ondelete="CASCADE"), nullable=False, index=True)
    
    # Forensic Time Metadata
    start_time = Column(DateTime(timezone=True), nullable=False, index=True)
    end_time = Column(DateTime(timezone=True), nullable=False, index=True)
    duration_seconds = Column(Float, nullable=False)
    
    # Disk Offset & Physical Carving Metadata
    sector_start = Column(BigInteger, nullable=True)
    sector_count = Column(BigInteger, nullable=True)
    byte_offset = Column(BigInteger, nullable=False)
    size_bytes = Column(BigInteger, nullable=False)
    
    # Status & Carving Indicators
    is_deleted = Column(Boolean, default=False, index=True)  # True = recovered from unallocated/deleted
    carve_method = Column(String(64), nullable=True)        # e.g., "INDEX_PARSED", "NAL_CARVER", "HEADER_WALKER"
    
    # Export File & Cryptographic Hash & Provenance Lineage
    extracted_file_path = Column(String(512), nullable=True)
    sha256_hash = Column(String(64), nullable=True)
    codec = Column(String(32), default="H.264")
    
    # Gap 1: Cryptographic Provenance Linkage at Parse Time
    source_parser_name = Column(String(64), nullable=True)
    source_evidence_sha256_at_parse_time = Column(String(64), nullable=True)
    parsed_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    @property
    def source_evidence_sha256(self) -> Optional[str]:
        return self.source_evidence_sha256_at_parse_time

    @source_evidence_sha256.setter
    def source_evidence_sha256(self, value: Optional[str]):
        self.source_evidence_sha256_at_parse_time = value

    @property
    def parser_name(self) -> Optional[str]:
        return self.source_parser_name

    @parser_name.setter
    def parser_name(self, value: Optional[str]):
        self.source_parser_name = value

    # Relationships
    evidence = relationship("EvidenceItem", back_populates="recordings")
    channel = relationship("CameraChannel", back_populates="recordings")

    def __repr__(self) -> str:
        return f"<RecordingChunk(id={self.id}, ch={self.channel_id}, start={self.start_time}, deleted={self.is_deleted})>"

