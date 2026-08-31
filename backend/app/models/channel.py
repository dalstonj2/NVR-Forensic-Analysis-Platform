from sqlalchemy import Column, Integer, String, ForeignKey
from sqlalchemy.orm import relationship
from app.core.database import Base


class CameraChannel(Base):
    """Camera Channel metadata found on the DVR/NVR."""
    __tablename__ = "camera_channels"

    id = Column(Integer, primary_key=True, index=True)
    evidence_id = Column(Integer, ForeignKey("evidence_items.id", ondelete="CASCADE"), nullable=False, index=True)
    channel_number = Column(Integer, nullable=False)
    name = Column(String(128), default="Camera")
    codec = Column(String(32), default="H.264")
    resolution = Column(String(32), nullable=True)  # e.g., "1920x1080"
    fps = Column(Integer, nullable=True)

    # Relationships
    evidence = relationship("EvidenceItem", back_populates="channels")
    recordings = relationship("RecordingChunk", back_populates="channel", cascade="all, delete-orphan")

    def __repr__(self) -> str:
        return f"<CameraChannel(ch={self.channel_number}, name='{self.name}')>"
