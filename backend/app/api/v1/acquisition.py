"""
Physical Disk Detection & Bit-Stream Acquisition API Endpoints
Provides forensic examiners with physical device enumeration, Software Write-Blocking (SWB),
live bit-stream imaging with dual SHA-256/MD5 hashing, and automated case evidence ingestion.
"""
from typing import List, Dict, Any
from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_permission, get_current_user
from app.core.rbac import Permission
from app.models.user import User
from app.models.case import Case
from app.models.evidence import EvidenceItem
from app.schemas.acquisition import (
    DiskDeviceResponse,
    WriteBlockRequest,
    WriteBlockResponse,
    AcquisitionStartRequest,
    AcquisitionStatusResponse,
    AcquisitionCancelResponse,
    AcquisitionAutoIngestRequest,
)
from app.schemas.evidence import EvidenceResponse
from app.parsers.registry import registry
from app.services.write_blocker import WriteBlockerService
from app.services.disk_acquisition import DiskDiscoveryService, DiskAcquisitionManager
from app.services.evidence_service import EvidenceService
from app.services.integrity.custody import record_custody_event
from app.core.logging import audit_logger

router = APIRouter()


@router.get("/devices", response_model=List[DiskDeviceResponse])
def list_connected_devices(
    current_user: User = Depends(require_permission(Permission.EVIDENCE_READ)),
):
    """
    Scans host system and enumerates all attached physical storage devices,
    vendor information, serial numbers, partitions, and write-blocking status.
    """
    try:
        return DiskDiscoveryService.list_disks()
    except Exception as e:
        audit_logger.error(f"Error enumerating connected physical disks: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to scan physical storage devices: {e}",
        )


@router.post("/software-write-block", response_model=WriteBlockResponse)
def apply_software_write_block(
    request: WriteBlockRequest,
    current_user: User = Depends(require_permission(Permission.EVIDENCE_INGEST)),
):
    """
    Applies software write-blocking on the target block device (unmounting partitions on macOS
    to prevent Spotlight/.fsevents writes, or setting kernel blockdev --setro on Linux).
    """
    try:
        res = WriteBlockerService.enable_software_write_block(
            request.device_path, force_unmount=request.force_unmount
        )
        return WriteBlockResponse(**res)
    except Exception as e:
        audit_logger.error(f"Failed to apply software write block on {request.device_path}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Error executing write-blocking commands: {e}",
        )


@router.post("/start", response_model=AcquisitionStatusResponse, status_code=status.HTTP_202_ACCEPTED)
def start_physical_acquisition(
    request: AcquisitionStartRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_INGEST)),
):
    """
    Initiates background bit-stream acquisition of physical storage media with live dual hashing
    and fault-tolerant sector zero-filling.
    """
    # Verify Case exists
    case = db.query(Case).filter(Case.id == request.case_id).first()
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case with ID {request.case_id} does not exist.",
        )

    try:
        task_response = DiskAcquisitionManager.start_acquisition(request)
        audit_logger.info(
            f"Physical acquisition started: Task {task_response.task_id} on {request.device_path} by {current_user.username}"
        )
        return task_response
    except Exception as e:
        audit_logger.exception(f"Failed to start acquisition on {request.device_path}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to launch acquisition task: {e}",
        )


@router.get("/status/{task_id}", response_model=AcquisitionStatusResponse)
def get_acquisition_status(
    task_id: str,
    current_user: User = Depends(require_permission(Permission.EVIDENCE_READ)),
):
    """Retrieves live real-time acquisition telemetry, speed, progress, ETA, and cryptographic hashes."""
    task = DiskAcquisitionManager.get_task(task_id)
    if not task:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Acquisition task '{task_id}' was not found.",
        )
    return task.to_response()


@router.post("/cancel/{task_id}", response_model=AcquisitionCancelResponse)
def cancel_acquisition(
    task_id: str,
    current_user: User = Depends(require_permission(Permission.EVIDENCE_INGEST)),
):
    """Cancels an active background acquisition task."""
    cancelled = DiskAcquisitionManager.cancel_task(task_id)
    if not cancelled:
        task = DiskAcquisitionManager.get_task(task_id)
        if not task:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Acquisition task '{task_id}' not found.",
            )
        return AcquisitionCancelResponse(
            task_id=task_id,
            status=task.status,
            message="Task could not be cancelled (may already be finished or failed).",
        )

    return AcquisitionCancelResponse(
        task_id=task_id,
        status="CANCELLED",
        message="Physical disk acquisition cancelled successfully.",
    )


@router.post("/auto-ingest/{task_id}", response_model=EvidenceResponse, status_code=status.HTTP_201_CREATED)
def auto_ingest_acquired_evidence(
    task_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_INGEST)),
):
    """
    Takes a completed bit-stream acquisition image, registers it as an EvidenceItem in the active Case,
    attaches SHA-256 and MD5 cryptographic hashes, records the ACQUIRED and HASHED Chain-of-Custody
    audit log entries, and auto-probes the proprietary surveillance filesystem.
    """
    task = DiskAcquisitionManager.get_task(task_id)
    if not task:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Acquisition task '{task_id}' not found.",
        )

    if task.status != "COMPLETED" or not task.output_path:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Cannot ingest evidence: Task status is '{task.status}'.",
        )

    image_path = Path(task.output_path)
    if not image_path.exists():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Acquired image file '{task.output_path}' not found on disk.",
        )

    case_id = task.request.case_id
    evidence_number = task.request.evidence_number

    # Verify Case exists
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case with ID {case_id} not found.",
        )

    try:
        # 1. Probe proprietary filesystem / video container
        detected_vendor = "Unknown"
        filesystem_type = "Unknown"
        confidence_score = 0
        file_size = image_path.stat().st_size

        with open(image_path, "rb") as f:
            parser, detection = registry.identify_best_match(f, file_size)
            if detection and detection.detected:
                detected_vendor = detection.vendor_name
                filesystem_type = detection.filesystem_type
                confidence_score = detection.confidence_score

        # 2. Create EvidenceItem
        evidence_item = EvidenceItem(
            case_id=case_id,
            evidence_number=evidence_number,
            file_path=str(image_path.resolve()),
            file_size_bytes=file_size,
            md5_hash=task.md5_hash,
            sha256_hash=task.sha256_hash,
            integrity_verified=True,
            detected_vendor=detected_vendor,
            filesystem_type=filesystem_type,
            confidence_score=confidence_score,
            status="INGESTED",
            is_read_only=True,
            notes=task.request.notes or f"Acquired from physical source {task.source_device}",
        )
        db.add(evidence_item)
        db.commit()
        db.refresh(evidence_item)

        # 3. Record Chain of Custody Audit Log (ACQUIRED action)
        record_custody_event(
            db=db,
            case_id=case_id,
            evidence_id=evidence_item.id,
            action="ACQUIRED",
            actor=current_user.username,
            description=f"Physical bit-stream acquired from {task.source_device} into {image_path.name}",
            reason="Forensic Physical Acquisition & Bit-Stream Imaging",
            metadata={
                "task_id": task_id,
                "source_device": task.source_device,
                "output_image": str(image_path),
                "total_bytes": task.bytes_processed,
                "sha256_hash": task.sha256_hash,
                "md5_hash": task.md5_hash,
                "write_block_status": task.write_block_status,
                "bad_sectors_count": task.bad_sectors_count,
            },
            actor_user_id=current_user.id,
        )

        # 4. Record Cryptographic Baseline Hash in Audit Log (HASHED action)
        record_custody_event(
            db=db,
            case_id=case_id,
            evidence_id=evidence_item.id,
            action="HASHED",
            actor=current_user.username,
            description=f"Dual cryptographic hashes computed: SHA-256={task.sha256_hash}, MD5={task.md5_hash}",
            metadata={
                "sha256": task.sha256_hash,
                "md5": task.md5_hash,
            },
            actor_user_id=current_user.id,
        )

        audit_logger.info(
            f"Successfully auto-ingested acquired image {image_path.name} as Evidence #{evidence_item.evidence_number} in Case #{case_id}"
        )

        return EvidenceResponse(
            id=evidence_item.id,
            case_id=evidence_item.case_id,
            evidence_number=evidence_item.evidence_number,
            file_path=evidence_item.file_path,
            file_size_bytes=evidence_item.file_size_bytes,
            md5_hash=evidence_item.md5_hash,
            sha256_hash=evidence_item.sha256_hash,
            integrity_verified=evidence_item.integrity_verified,
            detected_vendor=evidence_item.detected_vendor,
            filesystem_type=evidence_item.filesystem_type,
            confidence_score=evidence_item.confidence_score,
            status=evidence_item.status,
            notes=evidence_item.notes,
            ingested_at=evidence_item.ingested_at,
            processing_copy_path=evidence_item.processing_copy_path,
            manifest_path=evidence_item.manifest_path,
            is_read_only=evidence_item.is_read_only,
            preserved_at=evidence_item.preserved_at,
            deregistered_at=evidence_item.deregistered_at,
            deregistration_reason=evidence_item.deregistration_reason,
        )

    except Exception as e:
        db.rollback()
        audit_logger.exception(f"Failed to auto-ingest acquired task {task_id}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to ingest acquired evidence: {e}",
        )
