from datetime import datetime
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_permission
from app.core.rbac import Permission
from app.models.user import User
from app.models.recording import RecordingChunk
from app.models.channel import CameraChannel
from app.models.evidence import EvidenceItem
from app.schemas.recording import TimelineEvent

router = APIRouter()


@router.get("/case/{case_id}", response_model=List[TimelineEvent])
def get_case_timeline(
    case_id: int,
    start_time: Optional[datetime] = Query(None, description="Start of timeline window (UTC)"),
    end_time: Optional[datetime] = Query(None, description="End of timeline window (UTC)"),
    channel_id: Optional[int] = Query(None, description="Filter by single channel ID"),
    include_deleted: bool = Query(True, description="Include carved deleted segments"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.CASE_READ)),
):
    """
    Returns a unified, multi-camera synchronized timeline of video chunks for a forensic case
    with full forensic provenance (Gap 4: original evidence ID, parse-time SHA-256, parser used, byte offset).
    """
    # Join RecordingChunk with CameraChannel and EvidenceItem
    query = (
        db.query(
            RecordingChunk.id.label("recording_id"),
            RecordingChunk.evidence_id,
            RecordingChunk.channel_id,
            CameraChannel.channel_number,
            CameraChannel.name.label("channel_name"),
            RecordingChunk.start_time,
            RecordingChunk.end_time,
            RecordingChunk.duration_seconds,
            RecordingChunk.is_deleted,
            RecordingChunk.byte_offset,
            RecordingChunk.size_bytes,
            RecordingChunk.codec,
            RecordingChunk.source_parser_name.label("parser_used"),
            RecordingChunk.source_evidence_sha256_at_parse_time.label("evidence_sha256_at_parse"),
        )
        .join(CameraChannel, RecordingChunk.channel_id == CameraChannel.id)
        .join(EvidenceItem, RecordingChunk.evidence_id == EvidenceItem.id)
        .filter(EvidenceItem.case_id == case_id)
    )

    if channel_id:
        query = query.filter(RecordingChunk.channel_id == channel_id)
    if not include_deleted:
        query = query.filter(RecordingChunk.is_deleted == False)  # noqa: E712
    if start_time:
        query = query.filter(RecordingChunk.end_time >= start_time)
    if end_time:
        query = query.filter(RecordingChunk.start_time <= end_time)

    results = query.order_by(RecordingChunk.start_time.asc()).all()

    return [
        TimelineEvent(
            recording_id=r.recording_id,
            evidence_id=r.evidence_id,
            channel_id=r.channel_id,
            channel_number=r.channel_number,
            channel_name=r.channel_name,
            start_time=r.start_time,
            end_time=r.end_time,
            duration_seconds=r.duration_seconds,
            is_deleted=r.is_deleted,
            byte_offset=r.byte_offset,
            size_bytes=r.size_bytes,
            codec=r.codec,
            parser_used=r.parser_used,
            evidence_sha256_at_parse=r.evidence_sha256_at_parse,
        )
        for r in results
    ]

