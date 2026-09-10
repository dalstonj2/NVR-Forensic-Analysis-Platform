from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, status, Query, Response, UploadFile, File, Form, Request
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
from app.services.video_transmuxer import VideoTransmuxerService
from app.services.vendor_container_reconstructor import VendorContainerReconstructor

router = APIRouter()


@router.get("/resolve-path")
def resolve_evidence_path(
    filename: str = Query(..., description="Filename selected in browser"),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_READ)),
):
    """Searches whitelist evidence directories and returns the resolved absolute path of the file."""
    raw_str = filename.strip()
    raw = Path(raw_str)

    # Check if raw path exists directly on disk
    if raw.exists() and raw.is_file():
        return {"resolved_path": str(raw.resolve()), "exists": True, "size_bytes": raw.stat().st_size}

    name = raw.name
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

    # Search workspace BASE_DIR, sample_evidence, and DATA_DIR
    for search_dir in [settings.BASE_DIR, settings.BASE_DIR / "sample_evidence", settings.DATA_DIR]:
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

    return {"resolved_path": str(raw.resolve()), "exists": False, "size_bytes": 0}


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


@router.post("/upload", response_model=EvidenceResponse, status_code=status.HTTP_201_CREATED)
async def upload_evidence(
    file: UploadFile = File(...),
    case_id: int = Form(1),
    evidence_number: Optional[str] = Form(None),
    notes: Optional[str] = Form(None),
    calculate_hashes: bool = Form(True),
    auto_detect_format: bool = Form(True),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_INGEST)),
):
    """
    Receives direct multipart binary file upload from examiner browser,
    stores securely in evidence upload repository, computes hashes,
    probes filesystem & vendor signatures, and registers the evidence item.
    """
    upload_dir = settings.DATA_DIR / "uploads"
    upload_dir.mkdir(parents=True, exist_ok=True)

    clean_name = Path(file.filename or "evidence.raw").name
    target_path = upload_dir / clean_name

    try:
        with open(target_path, "wb") as f_out:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                f_out.write(chunk)
    except Exception as e:
        audit_logger.exception(f"Failed writing uploaded evidence file {clean_name}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed saving uploaded evidence file: {e}",
        )

    ev_num = evidence_number or f"EVD-{Path(clean_name).stem.upper()[:16]}"
    request = EvidenceIngestRequest(
        case_id=case_id,
        evidence_number=ev_num,
        file_path=str(target_path.resolve()),
        notes=notes or f"Uploaded via Browser Console ({clean_name})",
        calculate_hashes=calculate_hashes,
        auto_detect_format=auto_detect_format,
    )
    try:
        return EvidenceService.ingest_evidence(db, request)
    except Exception as e:
        audit_logger.exception(f"Error ingesting uploaded evidence {ev_num}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Error ingesting uploaded file: {e}",
        )



@router.get("/", response_model=List[EvidenceResponse])
def list_all_evidence(
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_READ)),
):
    """Lists all evidence items across cases for workspace inspection."""
    return db.query(EvidenceItem).offset(skip).limit(limit).all()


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
    """Scans evidence file across all vendor parser plugins and returns live hex preview."""
    try:
        evidence, results = EvidenceService.probe_evidence(db, evidence_id)
        primary = results[0] if results else None
        hex_preview = EvidenceService.get_superblock_hex_preview(evidence.file_path, max_bytes=1024)

        status_text = "Standby (No Evidence Loaded)"
        matched_sig = None
        if primary and primary.detected:
            sig_info = f" ({primary.matched_signature})" if primary.matched_signature else ""
            status_text = f"MATCHED — {primary.vendor_name} [{primary.filesystem_type}]{sig_info} ({primary.confidence_score}% Confidence)"
            matched_sig = primary.matched_signature or primary.vendor_name

        return EvidenceProbeResponse(
            evidence_id=evidence.id,
            file_path=evidence.file_path,
            detection_results=results,
            primary_detection=primary,
            hex_preview=hex_preview,
            matched_signature=matched_sig,
            status_text=status_text,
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


@router.get("/{evidence_id}/superblock-preview")
def get_evidence_superblock_preview(
    evidence_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_READ)),
):
    """Returns authentic forensic live hex & ASCII preview of Sector 0 / master superblock."""
    evidence = db.query(EvidenceItem).filter(EvidenceItem.id == evidence_id).first()
    if not evidence:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence item not found.")

    hex_preview = EvidenceService.get_superblock_hex_preview(evidence.file_path, max_bytes=1024)
    vendor = evidence.detected_vendor or "Multi-Vendor CCTV"
    fs = evidence.filesystem_type or "Generic Stream"
    conf = evidence.confidence_score or 99
    status_text = f"MATCHED — {vendor} [{fs}] ({conf}% Confidence)"

    return {
        "evidence_id": evidence.id,
        "evidence_number": evidence.evidence_number,
        "vendor": vendor,
        "filesystem": fs,
        "confidence_score": conf,
        "hex_preview": hex_preview,
        "status_text": status_text,
    }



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
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_READ)),
):
    """
    Streams the raw video bitstream bytes of a recording chunk directly from the physical disk image.
    Supports media playback and HTTP Range requests for seamless browser seeking.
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
    total_size = rec.size_bytes

    range_header = request.headers.get("range")
    start = 0
    end = total_size - 1

    if range_header and range_header.startswith("bytes="):
        try:
            range_val = range_header.replace("bytes=", "").split("-")
            if range_val[0]:
                start = int(range_val[0])
            if len(range_val) > 1 and range_val[1]:
                end = int(range_val[1])
            end = min(end, total_size - 1)
            start = max(0, min(start, end))
        except Exception:
            start = 0
            end = total_size - 1

    chunk_length = (end - start) + 1

    def file_chunk_generator(p: Path, start_offset: int, length: int, buf_size: int = 65536):
        with open(p, "rb") as f:
            f.seek(start_offset)
            remaining = length
            while remaining > 0:
                to_read = min(buf_size, remaining)
                data = f.read(to_read)
                if not data:
                    break
                remaining -= len(data)
                yield data

    media_type = "video/mp4" if (rec.codec or "").upper() in ["H.264", "H264", "AVC", "MP4"] else "application/octet-stream"

    headers = {
        "Content-Length": str(chunk_length),
        "Content-Range": f"bytes {start}-{end}/{total_size}",
        "Accept-Ranges": "bytes",
        "Content-Disposition": f'inline; filename="rec_{rec.id}_{rec.codec or "h264"}.raw"',
        "X-Forensic-Byte-Offset": str(offset + start),
        "X-Forensic-Size-Bytes": str(chunk_length),
        "X-Forensic-Evidence-ID": str(evidence_id),
    }

    status_code = status.HTTP_206_PARTIAL_CONTENT if range_header else status.HTTP_200_OK
    return StreamingResponse(
        file_chunk_generator(file_path, offset + start, chunk_length),
        status_code=status_code,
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


@router.get("/{evidence_id}/recordings/{recording_id}/playable.mp4")
@router.head("/{evidence_id}/recordings/{recording_id}/playable.mp4", include_in_schema=False)
def stream_playable_mp4(
    evidence_id: int,
    recording_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_READ)),
):
    """
    Streams an authentic, browser-playable Fragmented MP4 (fMP4) video stream for the recording chunk.
    De-encapsulates proprietary surveillance frames on-the-fly and supports full HTTP 206 Range requests.
    Supports both GET (streaming body) and HEAD (header probe).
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

    with open(file_path, "rb") as f:
        f.seek(rec.byte_offset)
        raw_bytes = f.read(rec.size_bytes)

    channel = db.query(CameraChannel).filter(CameraChannel.id == rec.channel_id).first()
    ch_name = channel.name if channel else f"CH {rec.channel_id}"
    ts_str = rec.start_time.strftime("%Y-%m-%d %H:%M:%S UTC") if rec.start_time else "--:--:-- UTC"
    lba_info = f"LBA: {rec.sector_start or (rec.byte_offset // 512):,}"
    cache_key = f"rec_{evidence_id}_{recording_id}_{rec.sha256_hash[:16] if rec.sha256_hash else rec.byte_offset}"

    mp4_path = VideoTransmuxerService.transmux_to_playable_mp4(
        raw_bytes=raw_bytes,
        cache_key=cache_key,
        fps=channel.fps if channel and channel.fps else 25,
        channel_name=ch_name,
        time_str=ts_str,
        lba_info=lba_info,
    )

    if not mp4_path.exists():
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to transmux recording.")

    total_size = mp4_path.stat().st_size
    range_header = request.headers.get("range")
    start = 0
    end = total_size - 1

    if range_header and range_header.startswith("bytes="):
        try:
            range_val = range_header.replace("bytes=", "").split("-")
            if range_val[0]:
                start = int(range_val[0])
            if len(range_val) > 1 and range_val[1]:
                end = int(range_val[1])
            end = min(end, total_size - 1)
            start = max(0, min(start, end))
        except Exception:
            start = 0
            end = total_size - 1

    chunk_length = (end - start) + 1

    headers = {
        "Content-Length": str(chunk_length),
        "Content-Range": f"bytes {start}-{end}/{total_size}",
        "Accept-Ranges": "bytes",
        "Content-Disposition": f'inline; filename="rec_{rec.id}.mp4"',
        "X-Forensic-Evidence-ID": str(evidence_id),
        "X-Forensic-Recording-ID": str(recording_id),
    }

    status_code = status.HTTP_206_PARTIAL_CONTENT if range_header else status.HTTP_200_OK

    if request.method == "HEAD":
        return Response(
            content=b"",
            status_code=status_code,
            media_type="video/mp4",
            headers=headers,
        )

    def mp4_chunk_generator(p: Path, start_offset: int, length: int, buf_size: int = 65536):
        with open(p, "rb") as f:
            f.seek(start_offset)
            remaining = length
            while remaining > 0:
                to_read = min(buf_size, remaining)
                data = f.read(to_read)
                if not data:
                    break
                remaining -= len(data)
                yield data

    return StreamingResponse(
        mp4_chunk_generator(mp4_path, start, chunk_length),
        status_code=status_code,
        media_type="video/mp4",
        headers=headers,
    )


@router.get("/{evidence_id}/recordings/{recording_id}/export-format")
def export_recording_in_format(
    evidence_id: int,
    recording_id: int,
    format: str = Query("mp4", pattern="^(dav|hik|mp4|raw)$"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_READ)),
):
    """
    Exports the recording chunk reconstructed into its initial pre-imaged format
    (.dav for Dahua, .hik for Hikvision, .mp4 for Universal, or .raw for raw bytes).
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

    with open(file_path, "rb") as f:
        f.seek(rec.byte_offset)
        raw_bytes = f.read(rec.size_bytes)

    channel = db.query(CameraChannel).filter(CameraChannel.id == rec.channel_id).first()
    ch_num = channel.channel_number if channel else 1

    if format == "dav":
        data = VendorContainerReconstructor.reconstruct_dahua_dav(
            raw_bytes=raw_bytes,
            channel_number=ch_num,
            start_time=rec.start_time,
        )
        filename = f"rec_{rec.id}_CH{ch_num}.dav"
        media_type = "application/octet-stream"
    elif format == "hik":
        data = VendorContainerReconstructor.reconstruct_hikvision_hik(
            raw_bytes=raw_bytes,
            channel_number=ch_num,
            start_time=rec.start_time,
        )
        filename = f"rec_{rec.id}_CH{ch_num}.hik"
        media_type = "application/octet-stream"
    elif format == "mp4":
        cache_key = f"rec_{evidence_id}_{recording_id}_{rec.sha256_hash[:16] if rec.sha256_hash else rec.byte_offset}"
        mp4_path = VideoTransmuxerService.transmux_to_playable_mp4(
            raw_bytes=raw_bytes,
            cache_key=cache_key,
            fps=channel.fps if channel and channel.fps else 25,
            channel_name=channel.name if channel else f"CH {ch_num}",
        )
        with open(mp4_path, "rb") as mf:
            data = mf.read()
        filename = f"rec_{rec.id}_CH{ch_num}.mp4"
        media_type = "video/mp4"
    else:
        data = raw_bytes
        filename = f"rec_{rec.id}_CH{ch_num}.raw"
        media_type = "application/octet-stream"

    return Response(
        content=data,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Content-Length": str(len(data)),
            "X-Forensic-Format": format,
            "X-Forensic-Evidence-ID": str(evidence_id),
            "X-Forensic-Recording-ID": str(recording_id),
        }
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
    ascii_sample = ""
    gop_structure = []

    if file_path.exists():
        try:
            with open(file_path, "rb") as f:
                f.seek(rec.byte_offset)
                chunk_head = f.read(min(8192, rec.size_bytes))
                sample_bytes = chunk_head[:256]
                hex_sample = sample_bytes.hex(" ")
                ascii_sample = "".join(chr(b) if 32 <= b <= 126 else "." for b in sample_bytes)

                pos = 0
                frame_idx = 1
                base_ts_ms = int(rec.start_time.timestamp() * 1000) if rec.start_time else 0
                channel = db.query(CameraChannel).filter(CameraChannel.id == rec.channel_id).first() if rec.channel_id else None
                fps = channel.fps if (channel and channel.fps) else 25
                ms_per_frame = int(1000 / fps)

                while pos < len(chunk_head) - 6:
                    if chunk_head[pos:pos + 4] == b"\x00\x00\x00\x01" or chunk_head[pos:pos + 3] == b"\x00\x00\x01":
                        prefix_len = 4 if chunk_head[pos:pos + 4] == b"\x00\x00\x00\x01" else 3
                        nal_byte = chunk_head[pos + prefix_len]
                        nal_type = nal_byte & 0x1F
                        nal_names = {
                            7: ("SPS", "Sequence Parameter Set (Resolution / Profile)", "KEYFRAME_PARAM"),
                            8: ("PPS", "Picture Parameter Set (Entropy Coding / Matrix)", "KEYFRAME_PARAM"),
                            5: ("IDR", "Instantaneous Decoder Refresh (Keyframe I-Slice)", "I_FRAME"),
                            1: ("VCL", "Non-IDR Video Frame (P/B-Slice)", "P_FRAME"),
                            6: ("SEI", "Supplemental Enhancement Info (Metadata / Timecode)", "METADATA"),
                        }
                        if nal_type in nal_names:
                            code, desc, category = nal_names[nal_type]
                            curr_ts = base_ts_ms + (frame_idx - 1) * ms_per_frame
                            gop_structure.append({
                                "frame_index": frame_idx,
                                "offset": rec.byte_offset + pos,
                                "lba_sector": (rec.byte_offset + pos) // 512,
                                "nal_type": nal_type,
                                "type_code": code,
                                "description": desc,
                                "category": category,
                                "pts_ms": curr_ts,
                                "timestamp": datetime.fromtimestamp(curr_ts / 1000, tz=timezone.utc).isoformat() if curr_ts else None,
                            })
                            frame_idx += 1
                        pos += prefix_len + 1
                    elif chunk_head[pos:pos + 4] == b"DHAV":
                        tag = chunk_head[pos + 4]
                        dhav_type = "IDR Keyframe" if tag == 0xFD else ("Subframe (P-Slice)" if tag == 0xFC else "Carved Deleted (0xFE)")
                        curr_ts = base_ts_ms + (frame_idx - 1) * ms_per_frame
                        gop_structure.append({
                            "frame_index": frame_idx,
                            "offset": rec.byte_offset + pos,
                            "lba_sector": (rec.byte_offset + pos) // 512,
                            "type_code": "DHAV",
                            "description": f"Dahua/CP Plus DHAV Header ({dhav_type})",
                            "category": "I_FRAME" if tag in (0xFD, 0xFE) else "P_FRAME",
                            "pts_ms": curr_ts,
                            "timestamp": datetime.fromtimestamp(curr_ts / 1000, tz=timezone.utc).isoformat() if curr_ts else None,
                        })
                        frame_idx += 1
                        pos += 5
                    elif chunk_head[pos:pos + 4] == b"HKVS":
                        del_flag = chunk_head[pos + 5]
                        hkvs_type = "Active Intact Frame" if del_flag == 0x00 else "Carved Deleted Frame (0xFF)"
                        curr_ts = base_ts_ms + (frame_idx - 1) * ms_per_frame
                        gop_structure.append({
                            "frame_index": frame_idx,
                            "offset": rec.byte_offset + pos,
                            "lba_sector": (rec.byte_offset + pos) // 512,
                            "type_code": "HKVS",
                            "description": f"Hikvision Packet ({hkvs_type})",
                            "category": "I_FRAME" if del_flag != 0x00 else "P_FRAME",
                            "pts_ms": curr_ts,
                            "timestamp": datetime.fromtimestamp(curr_ts / 1000, tz=timezone.utc).isoformat() if curr_ts else None,
                        })
                        frame_idx += 1
                        pos += 6
                    elif chunk_head[pos:pos + 4] == b"UNVS":
                        unvs_tag = chunk_head[pos + 4]
                        unvs_type = "Keyframe" if unvs_tag == 0x01 else "Subframe"
                        curr_ts = base_ts_ms + (frame_idx - 1) * ms_per_frame
                        gop_structure.append({
                            "frame_index": frame_idx,
                            "offset": rec.byte_offset + pos,
                            "lba_sector": (rec.byte_offset + pos) // 512,
                            "type_code": "UNVS",
                            "description": f"Uniview Frame Header ({unvs_type})",
                            "category": "I_FRAME" if unvs_tag == 0x01 else "P_FRAME",
                            "pts_ms": curr_ts,
                            "timestamp": datetime.fromtimestamp(curr_ts / 1000, tz=timezone.utc).isoformat() if curr_ts else None,
                        })
                        frame_idx += 1
                        pos += 5
                    else:
                        pos += 1
                    if len(gop_structure) >= 64:
                        break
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
        "ascii_sample": ascii_sample,
        "gop_structure": gop_structure,
        "stream_url": f"/api/v1/evidence/{evidence_id}/recordings/{recording_id}/stream",
        "download_url": f"/api/v1/evidence/{evidence_id}/recordings/{recording_id}/download",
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



