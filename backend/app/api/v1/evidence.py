from datetime import datetime, timezone
from pathlib import Path
from typing import List
from fastapi import APIRouter, Depends, HTTPException, status, Query, Response
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_permission
from app.core.rbac import Permission
from app.models.user import User
from app.models.evidence import EvidenceItem
from app.models.channel import CameraChannel
from app.models.recording import RecordingChunk
from app.schemas.evidence import (
    EvidenceIngestRequest,
    EvidenceDeregistrationRequest,
    EvidenceResponse,
    EvidenceProbeResponse,
    EvidenceHashVerifyResponse,
)
from app.schemas.recording import CameraChannelResponse, RecordingChunkResponse
from app.core.config import settings
from app.core.logging import audit_logger
from app.services.case_service import CaseService
from app.services.evidence_service import EvidenceService
from app.services.hash_service import HashService

router = APIRouter()


@router.get("/resolve-path")
def resolve_evidence_path(
    filename: str = Query(..., description="Filename selected in browser"),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_READ)),
):
    """Searches whitelist evidence directories and returns the resolved absolute path of the file."""
    name = Path(filename).name
    # Search allowed evidence directories
    for search_dir in settings.ALLOWED_EVIDENCE_DIRS:
        if not search_dir.exists():
            continue
        direct = search_dir / name
        if direct.exists() and direct.is_file():
            return {"resolved_path": str(direct.resolve()), "exists": True, "size_bytes": direct.stat().st_size}
        try:
            for found in search_dir.rglob(name):
                if found.is_file():
                    return {"resolved_path": str(found.resolve()), "exists": True, "size_bytes": found.stat().st_size}
        except Exception:
            pass

    # Fallback to sample_evidence directory
    fallback = settings.BASE_DIR / "sample_evidence" / name
    if fallback.exists():
        return {"resolved_path": str(fallback.resolve()), "exists": True, "size_bytes": fallback.stat().st_size}

    return {"resolved_path": str(Path(filename).resolve()), "exists": False, "size_bytes": 0}


@router.post("/ingest", response_model=EvidenceResponse, status_code=status.HTTP_201_CREATED)
def ingest_evidence(
    request: EvidenceIngestRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_INGEST)),
):
    """Ingests a raw forensic disk image, hashes it, and identifies vendor file format."""
    try:
        return EvidenceService.ingest_evidence(db, request)
    except PermissionError:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access to the specified evidence path is forbidden.",
        )
    except FileNotFoundError:
        audit_logger.exception(f"Evidence file not found during ingestion: {request.file_path}")
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="The specified evidence file could not be found or is inaccessible.",
        )
    except ValueError as e:
        audit_logger.warning(f"Validation error during evidence ingestion: {e}")
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except Exception:
        audit_logger.exception(f"Unexpected error ingesting evidence: {request.evidence_number}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An internal error occurred during evidence ingestion.",
        )


@router.get("/case/{case_id}", response_model=List[EvidenceResponse])
def list_evidence_by_case(
    case_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_READ)),
):
    """Lists all evidence items linked to a case."""
    return db.query(EvidenceItem).filter(EvidenceItem.case_id == case_id).all()


@router.get("/{evidence_id}", response_model=EvidenceResponse)
def get_evidence(
    evidence_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_READ)),
):
    """Retrieves specific evidence metadata."""
    evidence = db.query(EvidenceItem).filter(EvidenceItem.id == evidence_id).first()
    if not evidence:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence item not found.")
    return evidence


@router.post("/{evidence_id}/preserve", response_model=EvidenceResponse)
def preserve_evidence(
    evidence_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_PRESERVE)),
):
    """Creates a verified processing copy and preserves the original evidence."""
    try:
        return EvidenceService.create_processing_copy(
            db=db,
            evidence_id=evidence_id,
            actor=current_user.username,
            actor_user_id=current_user.id,
        )
    except FileNotFoundError:
        audit_logger.warning(f"Preservation source or copy missing for evidence ID {evidence_id}")
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="The evidence file or processing copy could not be found.",
        )
    except FileExistsError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A processing copy already exists for this evidence.",
        )
    except PermissionError:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access to the specified evidence path is forbidden.",
        )
    except ValueError as e:
        audit_logger.warning(f"Preservation validation error for evidence ID {evidence_id}: {e}")
        if "not found" in str(e).lower():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Evidence item not found.",
            )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except Exception:
        audit_logger.exception(f"Failed to preserve evidence ID {evidence_id}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to preserve evidence.",
        )


@router.delete("/{evidence_id}/permanent", status_code=status.HTTP_200_OK)
def delete_evidence_permanent(
    evidence_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_DELETE)),
):
    """Permanently deletes an evidence record and its child channels/recordings."""
    success = EvidenceService.delete_evidence(db, evidence_id)
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Evidence item with ID {evidence_id} not found.",
        )
    return {"message": f"Evidence #{evidence_id} deleted permanently.", "id": evidence_id}


@router.delete("/{evidence_id}", response_model=EvidenceResponse)
def deregister_evidence(
    evidence_id: int,
    request: EvidenceDeregistrationRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_DEREGISTER)),
):
    """Deregisters evidence logically without deleting its record or files."""
    try:
        return EvidenceService.deregister_evidence(
            db=db,
            evidence_id=evidence_id,
            reason=request.reason,
            actor=current_user.username,
            actor_user_id=current_user.id,
        )
    except ValueError as e:
        audit_logger.warning(f"Deregistration validation error for evidence ID {evidence_id}: {e}")
        if "not found" in str(e).lower():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Evidence item not found.",
            )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except Exception:
        audit_logger.exception(f"Failed to deregister evidence ID {evidence_id}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to deregister evidence.",
        )


@router.post("/{evidence_id}/verify-hash", response_model=EvidenceHashVerifyResponse)
def verify_evidence_hash(
    evidence_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_VERIFY)),
):
    """Re-hashes the physical disk image to cryptographically verify evidence integrity."""
    evidence = db.query(EvidenceItem).filter(EvidenceItem.id == evidence_id).first()
    if not evidence:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence item not found.")
    
    path = Path(evidence.file_path)
    if not path.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence file missing on disk.")

    md5_hash, sha256_hash = HashService.calculate_hashes(path)
    
    # Forensic Integrity: Must have an established baseline hash to compare against
    integrity_ok = bool(
        evidence.sha256_hash
        and evidence.sha256_hash.lower() == sha256_hash.lower()
    )

    evidence.integrity_verified = integrity_ok
    db.commit()

    # Log verification action in chain-of-custody audit log
    CaseService.log_audit(
        db=db,
        case_id=evidence.case_id,
        evidence_id=evidence.id,
        action="VERIFY_HASH",
        actor=current_user.username,
        description=(
            f"Cryptographic hash verification {'PASSED' if integrity_ok else 'FAILED/UNVERIFIED'}. "
            f"Computed SHA-256: {sha256_hash}. Baseline SHA-256: {evidence.sha256_hash or 'NONE'}."
        ),
        metadata_json={
            "integrity_verified": integrity_ok,
            "computed_sha256": sha256_hash,
            "computed_md5": md5_hash,
            "baseline_sha256": evidence.sha256_hash,
        },
    )

    return EvidenceHashVerifyResponse(
        evidence_id=evidence.id,
        md5_hash=md5_hash,
        sha256_hash=sha256_hash,
        file_size_bytes=path.stat().st_size,
        integrity_verified=integrity_ok,
        verification_time=datetime.now(timezone.utc),
    )


@router.post("/{evidence_id}/probe", response_model=EvidenceProbeResponse)
def probe_evidence(
    evidence_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_READ)),
):
    """Scans evidence file across all vendor parser plugins."""
    try:
        evidence, results = EvidenceService.probe_evidence(db, evidence_id)
        return EvidenceProbeResponse(
            evidence_id=evidence.id,
            file_path=evidence.file_path,
            detection_results=results,
            primary_detection=results[0] if results else None,
        )
    except ValueError as e:
        audit_logger.warning(f"Probe validation error for evidence ID {evidence_id}: {e}")
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
    except Exception:
        audit_logger.exception(f"Failed to probe evidence ID {evidence_id}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to probe evidence file format.",
        )


@router.post("/{evidence_id}/parse")
def parse_and_extract_evidence(
    evidence_id: int,
    carve_deleted: bool = Query(True, description="Attempt deleted video frame carving"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_PARSE)),
):
    """Executes parser and carver on the evidence image with full identity binding."""
    try:
        return EvidenceService.parse_and_extract(
            db,
            evidence_id,
            carve_deleted=carve_deleted,
            actor=current_user.username,
            actor_user_id=current_user.id,
        )
    except ValueError as e:
        audit_logger.warning(f"Parse validation error for evidence ID {evidence_id}: {e}")
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
    except Exception:
        audit_logger.exception(f"Failed parsing evidence ID {evidence_id}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to extract forensic streams and video chunks from evidence.",
        )



@router.get("/{evidence_id}/channels", response_model=List[CameraChannelResponse])
def get_evidence_channels(
    evidence_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_READ)),
):
    """Lists camera channels detected on the DVR evidence."""
    return db.query(CameraChannel).filter(CameraChannel.evidence_id == evidence_id).all()


@router.get("/{evidence_id}/recordings", response_model=List[RecordingChunkResponse])
def get_evidence_recordings(
    evidence_id: int,
    channel_id: int = Query(None, description="Filter by specific channel"),
    include_deleted: bool = Query(True, description="Include recovered deleted chunks"),
    skip: int = 0,
    limit: int = 200,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_READ)),
):
    """Lists extracted and carved recording chunks for the evidence."""
    query = db.query(RecordingChunk).filter(RecordingChunk.evidence_id == evidence_id)
    if channel_id:
        query = query.filter(RecordingChunk.channel_id == channel_id)
    if not include_deleted:
        query = query.filter(RecordingChunk.is_deleted == False)  # noqa: E712
    return query.order_by(RecordingChunk.start_time.asc()).offset(skip).limit(limit).all()


@router.get("/{evidence_id}/recordings/{recording_id}", response_model=RecordingChunkResponse)
def get_single_recording(
    evidence_id: int,
    recording_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_READ)),
):
    """Retrieves metadata for a specific extracted or carved recording chunk."""
    rec = (
        db.query(RecordingChunk)
        .filter(RecordingChunk.id == recording_id, RecordingChunk.evidence_id == evidence_id)
        .first()
    )
    if not rec:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Recording #{recording_id} not found for evidence #{evidence_id}.",
        )
    return rec


@router.get("/{evidence_id}/recordings/{recording_id}/stream")
def stream_recording_chunk(
    evidence_id: int,
    recording_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_READ)),
):
    """
    Streams the raw video bitstream bytes of a recording chunk directly from the physical disk image.
    Supports media playback and range requests.
    """
    evidence = db.query(EvidenceItem).filter(EvidenceItem.id == evidence_id).first()
    if not evidence:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence item not found.")

    rec = (
        db.query(RecordingChunk)
        .filter(RecordingChunk.id == recording_id, RecordingChunk.evidence_id == evidence_id)
        .first()
    )
    if not rec:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Recording chunk not found.")

    file_path = Path(evidence.processing_copy_path or evidence.file_path)
    if not file_path.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence disk image file not found.")

    offset = rec.byte_offset
    size = rec.size_bytes

    def file_chunk_generator(p: Path, start_offset: int, total_size: int, buf_size: int = 65536):
        with open(p, "rb") as f:
            f.seek(start_offset)
            remaining = total_size
            while remaining > 0:
                to_read = min(buf_size, remaining)
                data = f.read(to_read)
                if not data:
                    break
                remaining -= len(data)
                yield data

    media_type = "video/mp4" if (rec.codec or "").upper() in ["H.264", "H264", "AVC", "MP4"] else "application/octet-stream"

    headers = {
        "Content-Length": str(size),
        "Accept-Ranges": "bytes",
        "Content-Disposition": f'inline; filename="rec_{rec.id}_{rec.codec or "h264"}.raw"',
        "X-Forensic-Byte-Offset": str(offset),
        "X-Forensic-Size-Bytes": str(size),
        "X-Forensic-Evidence-ID": str(evidence_id),
    }

    return StreamingResponse(
        file_chunk_generator(file_path, offset, size),
        media_type=media_type,
        headers=headers,
    )


@router.get("/{evidence_id}/recordings/{recording_id}/download")
def download_recording_chunk(
    evidence_id: int,
    recording_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_READ)),
):
    """
    Downloads the recording chunk as a standalone bitstream evidence file with forensic metadata filename.
    """
    evidence = db.query(EvidenceItem).filter(EvidenceItem.id == evidence_id).first()
    if not evidence:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence item not found.")

    rec = (
        db.query(RecordingChunk)
        .filter(RecordingChunk.id == recording_id, RecordingChunk.evidence_id == evidence_id)
        .first()
    )
    if not rec:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Recording chunk not found.")

    file_path = Path(evidence.processing_copy_path or evidence.file_path)
    if not file_path.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence disk image file not found.")

    offset = rec.byte_offset
    size = rec.size_bytes

    def file_chunk_generator(p: Path, start_offset: int, total_size: int, buf_size: int = 65536):
        with open(p, "rb") as f:
            f.seek(start_offset)
            remaining = total_size
            while remaining > 0:
                to_read = min(buf_size, remaining)
                data = f.read(to_read)
                if not data:
                    break
                remaining -= len(data)
                yield data

    filename = f"EVD_{evidence_id}_REC_{rec.id}_CH{rec.channel_id}_{rec.codec or 'stream'}.raw"
    headers = {
        "Content-Length": str(size),
        "Content-Disposition": f'attachment; filename="{filename}"',
        "X-Forensic-Byte-Offset": str(offset),
        "X-Forensic-Size-Bytes": str(size),
    }

    return StreamingResponse(
        file_chunk_generator(file_path, offset, size),
        media_type="application/octet-stream",
        headers=headers,
    )


@router.get("/{evidence_id}/recordings/{recording_id}/preview")
def get_recording_preview(
    evidence_id: int,
    recording_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_READ)),
):
    """
    Returns forensic byte inspections, GOP structure estimate, and hex preview for the chunk.
    """
    evidence = db.query(EvidenceItem).filter(EvidenceItem.id == evidence_id).first()
    if not evidence:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence item not found.")

    rec = (
        db.query(RecordingChunk)
        .filter(RecordingChunk.id == recording_id, RecordingChunk.evidence_id == evidence_id)
        .first()
    )
    if not rec:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Recording chunk not found.")

    file_path = Path(evidence.processing_copy_path or evidence.file_path)
    hex_sample = ""
    if file_path.exists():
        try:
            with open(file_path, "rb") as f:
                f.seek(rec.byte_offset)
                sample_bytes = f.read(min(128, rec.size_bytes))
                hex_sample = sample_bytes.hex(" ")
        except Exception:
            pass

    channel = db.query(CameraChannel).filter(CameraChannel.id == rec.channel_id).first()

    return {
        "recording_id": rec.id,
        "evidence_id": rec.evidence_id,
        "channel_id": rec.channel_id,
        "channel_name": channel.name if channel else f"Channel {rec.channel_id}",
        "start_time": rec.start_time.isoformat() if rec.start_time else None,
        "end_time": rec.end_time.isoformat() if rec.end_time else None,
        "duration_seconds": rec.duration_seconds,
        "sector_start": rec.sector_start,
        "sector_count": rec.sector_count,
        "byte_offset": rec.byte_offset,
        "size_bytes": rec.size_bytes,
        "is_deleted": rec.is_deleted,
        "carve_method": rec.carve_method,
        "codec": rec.codec,
        "sha256_hash": rec.sha256_hash,
        "source_parser_name": rec.source_parser_name,
        "hex_sample": hex_sample,
    }


@router.get("/{evidence_id}/traceability")
def get_evidence_traceability(
    evidence_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_READ)),
):
    """
    Returns the complete, unbroken forensic chain-of-custody lineage graph:
    Raw Evidence -> SHA-256 -> Vendor Detection -> Parser -> Recording Chunks -> Offsets -> Hashes -> Audit Events
    """
    result = EvidenceService.get_evidence_traceability(db, evidence_id)
    if not result:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Evidence with ID {evidence_id} not found.",
        )
    return result



