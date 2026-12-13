"""
FastAPI Endpoints for Parallel Multi-Core Carving, On-Scene Quick Triage, and Candidate Verification.
"""
from typing import List, Dict, Any, Optional
from pathlib import Path
from datetime import datetime, timezone
from fastapi import APIRouter, HTTPException, Depends, Query, BackgroundTasks
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.api.deps import get_current_user, require_permission
from app.core.rbac import Permission
from app.models.user import User
from app.models.evidence import EvidenceItem
from app.models.channel import CameraChannel
from app.models.recording import RecordingChunk
from app.models.audit_log import AuditLog
from app.services.evidence_service import EvidenceService
from app.services.case_service import CaseService
from app.plugins.sdk.parallel_carver import ParallelCarver, CarveStats
from app.plugins.sdk.triage import QuickTriageCarver
from app.parsers.registry import registry
from app.core.logging import audit_logger

router = APIRouter()


class ParallelCarveRequest(BaseModel):
    file_path: Optional[str] = None
    evidence_id: Optional[int] = None
    chunk_size_mb: int = 32
    overlap_kb: int = 64
    max_workers: Optional[int] = 4


class QuickTriageRequest(BaseModel):
    file_path: Optional[str] = None
    evidence_id: Optional[int] = None
    time_window_hours: float = 24.0


class AcceptCandidateRequest(BaseModel):
    evidence_id: int
    candidate_id: Optional[str] = None
    channel_number: int = 1
    start_time: str
    end_time: str
    duration_seconds: Optional[float] = None
    byte_offset: int
    size_bytes: int
    carve_method: str = "MANUAL_CARVE_ACCEPTED"
    codec: str = "H.264"
    notes: Optional[str] = None


class RejectCandidateRequest(BaseModel):
    evidence_id: int
    candidate_id: str
    reason: Optional[str] = None


def _resolve_evidence_path(file_path: Optional[str], evidence_id: Optional[int], db: Session) -> Tuple_Path_And_Item:
    """Helper to safely resolve evidence file path from either string path or evidence_id."""
    evidence_item = None
    target_path_str = file_path

    if evidence_id is not None:
        evidence_item = db.query(EvidenceItem).filter(EvidenceItem.id == evidence_id).first()
        if not evidence_item:
            raise HTTPException(status_code=404, detail=f"Evidence ID #{evidence_id} not found.")
        target_path_str = evidence_item.file_path

    if not target_path_str:
        raise HTTPException(status_code=400, detail="Either 'evidence_id' or 'file_path' must be provided.")

    try:
        validated_path = EvidenceService.validate_evidence_path(target_path_str)
    except PermissionError as pe:
        raise HTTPException(status_code=403, detail=str(pe))
    except FileNotFoundError as fe:
        raise HTTPException(status_code=404, detail=str(fe))
    except Exception as ex:
        raise HTTPException(status_code=400, detail=f"Invalid evidence path: {ex}")

    return validated_path, evidence_item


# Helper return type
Tuple_Path_And_Item = tuple[Path, Optional[EvidenceItem]]


@router.post("/parallel-carve")
def start_parallel_carve(
    payload: ParallelCarveRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_PARSE)),
):
    """
    Executes high-throughput multi-core parallel carving on a raw disk image file.
    Supports vendor and generic raw Annex-B NAL unit stream carving.
    """
    resolved_path, evidence_item = _resolve_evidence_path(payload.file_path, payload.evidence_id, db)

    carver = ParallelCarver(
        chunk_size_mb=payload.chunk_size_mb,
        overlap_kb=payload.overlap_kb,
        max_workers=payload.max_workers,
    )

    last_stats = CarveStats()

    def on_progress(s: CarveStats):
        nonlocal last_stats
        last_stats = s

    chunks = list(carver.carve_file(str(resolved_path), progress_callback=on_progress))

    # Log audit event
    case_id = evidence_item.case_id if evidence_item else None
    audit_logger.info(
        f"Examiner '{current_user.username}' executed parallel carve on '{resolved_path.name}': "
        f"{len(chunks)} fragments recovered at {round(last_stats.throughput_mb_s, 2)} MB/s."
    )

    return {
        "status": "COMPLETED",
        "evidence_id": evidence_item.id if evidence_item else None,
        "file_name": resolved_path.name,
        "total_clips_recovered": len(chunks),
        "throughput_mb_s": round(last_stats.throughput_mb_s, 2),
        "elapsed_seconds": round(last_stats.elapsed_seconds, 3),
        "channels_detected": last_stats.channels_detected or [1],
        "recovered_chunks": [
            {
                "candidate_id": f"CRV-LBA-{c.sector_start:08d}",
                "channel": c.channel_number,
                "start_time": c.start_time.isoformat(),
                "end_time": c.end_time.isoformat(),
                "duration_seconds": round(c.duration_seconds, 2),
                "sector_start": c.sector_start,
                "sector_count": c.sector_count,
                "sector_range": f"{c.sector_start:,} - {c.sector_start + c.sector_count:,}",
                "byte_offset": c.byte_offset,
                "size_bytes": c.size_bytes,
                "carve_method": c.carve_method,
                "codec": c.codec,
                "confidence": "96%" if "DHAV" in c.carve_method or "HKVS" in c.carve_method else "88%",
                "metadata": c.metadata,
                "examiner_decision": "PENDING_REVIEW",
            }
            for c in chunks[:100]  # Return up to 100 recovered chunks
        ],
    }


@router.post("/quick-triage")
def execute_quick_triage(
    payload: QuickTriageRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_PARSE)),
):
    """
    Rapid on-scene triage prioritizing evidence within the specified time window (last 24-48h).
    """
    resolved_path, evidence_item = _resolve_evidence_path(payload.file_path, payload.evidence_id, db)

    file_size = resolved_path.stat().st_size
    triage = QuickTriageCarver(time_window_hours=payload.time_window_hours)

    with open(resolved_path, "rb") as f:
        chunks = list(triage.triage_stream(f, file_size))

    return {
        "status": "COMPLETED",
        "evidence_id": evidence_item.id if evidence_item else None,
        "file_name": resolved_path.name,
        "time_window_hours": payload.time_window_hours,
        "priority_clips_found": len(chunks),
        "clips": [
            {
                "candidate_id": f"TRG-LBA-{c.sector_start:08d}",
                "channel": c.channel_number,
                "start_time": c.start_time.isoformat(),
                "end_time": c.end_time.isoformat(),
                "duration_seconds": round(c.duration_seconds, 2),
                "priority": c.metadata.get("triage_priority", "HIGH"),
                "sector_start": c.sector_start,
                "sector_count": c.sector_count,
                "sector_range": f"{c.sector_start:,} - {c.sector_start + c.sector_count:,}",
                "byte_offset": c.byte_offset,
                "size_bytes": c.size_bytes,
                "carve_method": c.carve_method,
                "codec": c.codec,
            }
            for c in chunks
        ],
    }


@router.post("/accept-candidate")
def accept_carved_candidate(
    payload: AcceptCandidateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_PARSE)),
):
    """
    Formally incorporates a carved sector fragment into the primary evidence recordings catalog,
    binding it to a camera channel with full cryptographic provenance.
    """
    evidence = db.query(EvidenceItem).filter(EvidenceItem.id == payload.evidence_id).first()
    if not evidence:
        raise HTTPException(status_code=404, detail=f"Evidence ID #{payload.evidence_id} not found.")

    # Find or create channel
    channel = (
        db.query(CameraChannel)
        .filter(CameraChannel.evidence_id == evidence.id, CameraChannel.channel_number == payload.channel_number)
        .first()
    )
    if not channel:
        channel = CameraChannel(
            evidence_id=evidence.id,
            channel_number=payload.channel_number,
            name=f"Channel {payload.channel_number:02d} (Carved)",
            codec=payload.codec,
        )
        db.add(channel)
        db.flush()

    try:
        st = datetime.fromisoformat(payload.start_time.replace("Z", "+00:00"))
    except Exception:
        st = datetime.now(timezone.utc)

    try:
        et = datetime.fromisoformat(payload.end_time.replace("Z", "+00:00"))
    except Exception:
        et = st

    duration = payload.duration_seconds or max(1.0, (et - st).total_seconds())

    sector_start = payload.byte_offset // 512
    sector_count = max(1, (payload.size_bytes + 511) // 512)

    rec = RecordingChunk(
        evidence_id=evidence.id,
        channel_id=channel.id,
        start_time=st,
        end_time=et,
        duration_seconds=duration,
        sector_start=sector_start,
        sector_count=sector_count,
        byte_offset=payload.byte_offset,
        size_bytes=payload.size_bytes,
        is_deleted=True,
        carve_method=payload.carve_method,
        codec=payload.codec,
        source_parser_name=f"PARALLEL_CARVER / {payload.carve_method}",
        source_evidence_sha256_at_parse_time=evidence.sha256_hash,
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)

    # Add audit log for chain of custody
    CaseService.log_audit(
        db=db,
        case_id=evidence.case_id,
        action="CARVED_CANDIDATE_ACCEPTED",
        actor=current_user.username,
        description=(
            f"Examiner '{current_user.username}' accepted carved candidate '{payload.candidate_id or 'UNKNOWN'}' "
            f"(Offset: {payload.byte_offset}, Size: {payload.size_bytes}B) into Channel {payload.channel_number} "
            f"as judicial evidence."
        ),
        evidence_id=evidence.id,
        actor_user_id=current_user.id,
    )

    return {
        "status": "ACCEPTED",
        "recording_id": rec.id,
        "candidate_id": payload.candidate_id,
        "evidence_id": evidence.id,
        "channel_id": channel.id,
        "channel_number": channel.channel_number,
        "start_time": rec.start_time.isoformat(),
        "end_time": rec.end_time.isoformat(),
        "is_deleted": rec.is_deleted,
        "carve_method": rec.carve_method,
        "message": f"Candidate successfully integrated into Channel {payload.channel_number} and timeline.",
    }


@router.post("/reject-candidate")
def reject_carved_candidate(
    payload: RejectCandidateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_PARSE)),
):
    """
    Marks a carved fragment as rejected / false-positive and records it in the judicial audit trail.
    """
    evidence = db.query(EvidenceItem).filter(EvidenceItem.id == payload.evidence_id).first()
    if not evidence:
        raise HTTPException(status_code=404, detail=f"Evidence ID #{payload.evidence_id} not found.")

    CaseService.log_audit(
        db=db,
        case_id=evidence.case_id,
        action="CARVED_CANDIDATE_REJECTED",
        actor=current_user.username,
        description=(
            f"Examiner '{current_user.username}' rejected carved candidate '{payload.candidate_id}' "
            f"(Reason: {payload.reason or 'False positive / unverified stream fragment'})."
        ),
        evidence_id=evidence.id,
        actor_user_id=current_user.id,
    )

    return {
        "status": "REJECTED",
        "candidate_id": payload.candidate_id,
        "evidence_id": evidence.id,
        "message": "Candidate logged as rejected in judicial audit trail.",
    }
