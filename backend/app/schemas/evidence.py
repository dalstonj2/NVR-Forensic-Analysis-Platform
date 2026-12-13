from datetime import datetime, timezone
from typing import Optional, List
from pydantic import BaseModel, ConfigDict, Field, field_validator, field_serializer
from app.schemas.parser import DetectionResult


class EvidenceBase(BaseModel):
    evidence_number: str
    file_path: str
    notes: Optional[str] = None


class EvidenceIngestRequest(EvidenceBase):
    case_id: int
    calculate_hashes: bool = True
    auto_detect_format: bool = True


class EvidenceDeregistrationRequest(BaseModel):
    reason: str = Field(..., min_length=1, max_length=2000)

    @field_validator("reason")
    @classmethod
    def validate_reason(cls, value: str) -> str:
        trimmed = value.strip()
        if not trimmed:
            raise ValueError("Deregistration reason must not be blank.")
        return trimmed


class EvidenceHashVerifyResponse(BaseModel):
    evidence_id: int
    md5_hash: str
    sha256_hash: str
    file_size_bytes: int
    integrity_verified: bool
    verification_time: datetime

    @field_serializer("verification_time")
    def serialize_verification_time(self, dt: Optional[datetime], _info):
        if dt is None:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.isoformat()


class EvidenceResponse(EvidenceBase):
    id: int
    case_id: int
    file_size_bytes: int
    md5_hash: Optional[str] = None
    sha256_hash: Optional[str] = None
    integrity_verified: bool
    detected_vendor: str
    filesystem_type: str
    confidence_score: int
    status: str
    ingested_at: datetime
    processing_copy_path: Optional[str] = None
    manifest_path: Optional[str] = None
    is_read_only: bool
    preserved_at: Optional[datetime] = None
    deregistered_at: Optional[datetime] = None
    deregistration_reason: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)

    @field_serializer("ingested_at", "preserved_at", "deregistered_at")
    def serialize_evidence_datetimes(self, dt: Optional[datetime], _info):
        if dt is None:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.isoformat()


class EvidenceProbeResponse(BaseModel):
    evidence_id: int
    file_path: str
    detection_results: List[DetectionResult]
    primary_detection: Optional[DetectionResult] = None
    hex_preview: Optional[str] = None
    matched_signature: Optional[str] = None
    status_text: Optional[str] = None

