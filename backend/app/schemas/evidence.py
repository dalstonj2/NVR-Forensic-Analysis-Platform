from datetime import datetime
from typing import Optional, List
from pydantic import BaseModel, ConfigDict
from app.schemas.parser import DetectionResult


class EvidenceBase(BaseModel):
    evidence_number: str
    file_path: str
    notes: Optional[str] = None


class EvidenceIngestRequest(EvidenceBase):
    case_id: int
    calculate_hashes: bool = True
    auto_detect_format: bool = True


class EvidenceHashVerifyResponse(BaseModel):
    evidence_id: int
    md5_hash: str
    sha256_hash: str
    file_size_bytes: int
    integrity_verified: bool
    verification_time: datetime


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

    model_config = ConfigDict(from_attributes=True)


class EvidenceProbeResponse(BaseModel):
    evidence_id: int
    file_path: str
    detection_results: List[DetectionResult]
    primary_detection: Optional[DetectionResult] = None
