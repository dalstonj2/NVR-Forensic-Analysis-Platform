from datetime import datetime, timezone
from typing import Optional, List
from pydantic import BaseModel, ConfigDict, field_serializer


class CameraChannelResponse(BaseModel):
    id: int
    evidence_id: int
    channel_number: int
    name: str
    codec: str
    resolution: Optional[str] = None
    fps: Optional[int] = None

    model_config = ConfigDict(from_attributes=True)


class RecordingChunkResponse(BaseModel):
    id: int
    evidence_id: int
    channel_id: int
    start_time: datetime
    end_time: datetime
    duration_seconds: float
    sector_start: Optional[int] = None
    sector_count: Optional[int] = None
    byte_offset: int
    size_bytes: int
    is_deleted: bool
    carve_method: Optional[str] = None
    extracted_file_path: Optional[str] = None
    sha256_hash: Optional[str] = None
    codec: str
    source_parser_name: Optional[str] = None
    source_evidence_sha256_at_parse_time: Optional[str] = None
    parsed_at: Optional[datetime] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)

    @field_serializer("start_time", "end_time", "parsed_at", "created_at")
    def serialize_recording_datetimes(self, dt: Optional[datetime], _info):
        if dt is None:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.isoformat()


class TimelineQuery(BaseModel):
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    channel_ids: Optional[List[int]] = None
    include_deleted: bool = True


class TimelineEvent(BaseModel):
    recording_id: int
    evidence_id: int
    channel_id: int
    channel_number: int
    channel_name: str
    start_time: datetime
    end_time: datetime
    duration_seconds: float
    is_deleted: bool
    byte_offset: int
    size_bytes: int
    codec: str
    evidence_sha256_at_parse: Optional[str] = None
    parser_used: Optional[str] = None
    audit_log_id: Optional[int] = None

    model_config = ConfigDict(from_attributes=True)

    @field_serializer("start_time", "end_time")
    def serialize_timeline_datetimes(self, dt: Optional[datetime], _info):
        if dt is None:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.isoformat()

