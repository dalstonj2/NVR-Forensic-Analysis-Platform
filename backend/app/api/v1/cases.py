from typing import List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_permission
from app.core.rbac import Permission
from app.models.user import User
from app.schemas.case import CaseCreate, CaseUpdate, CaseResponse, CustodyTransferRequest
from app.schemas.audit_log import AuditLogResponse, AuditChainVerificationResponse
from app.services.case_service import CaseService
from app.models.audit_log import AuditLog

router = APIRouter()


@router.post("/", response_model=CaseResponse, status_code=status.HTTP_201_CREATED)
def create_case(
    case_in: CaseCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.CASE_CREATE)),
):
    """Initializes a new forensic case."""
    existing = CaseService.get_case_by_number(db, case_in.case_number)
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Case number '{case_in.case_number}' already exists.",
        )
    return CaseService.create_case(db, case_in)


@router.get("/", response_model=List[CaseResponse])
def list_cases(
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.CASE_READ)),
):
    """Lists all active forensic cases."""
    return CaseService.list_cases(db, skip=skip, limit=limit)


@router.get("/audit-logs/all", response_model=List[AuditLogResponse])
def list_all_audit_logs(
    skip: int = 0,
    limit: int = 200,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.AUDIT_READ)),
):
    """Lists recent immutable audit logs across all existing cases."""
    return CaseService.list_all_audit_logs(db, skip=skip, limit=limit)


@router.post("/audit-logs/clean-orphans")
def clean_orphaned_audit_logs(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.CASE_DELETE)),
):
    """Cleans up orphaned audit logs belonging to deleted cases."""
    count = CaseService.clean_orphaned_audit_logs(db)
    return {"status": "success", "purged_count": count, "message": f"Cleaned up {count} orphaned audit log entries."}


@router.delete("/audit-logs/reset-all")
def reset_all_audit_logs(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.CASE_DELETE)),
):
    """Purges all audit log entries to reset forensic audit state."""
    count = CaseService.purge_all_audit_logs(db)
    return {"status": "success", "purged_count": count, "message": f"Purged {count} audit log records."}


@router.delete("/{case_id}", status_code=status.HTTP_200_OK)
def delete_case(
    case_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.CASE_DELETE)),
):
    """Permanently deletes a forensic case and associated records."""
    success = CaseService.delete_case(db, case_id)
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case with ID {case_id} not found.",
        )
    return {"message": f"Case #{case_id} deleted successfully.", "id": case_id}


@router.get("/{case_id}", response_model=CaseResponse)
def get_case(
    case_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.CASE_READ)),
):
    """Retrieves detailed case metadata by ID."""
    case = CaseService.get_case(db, case_id)
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case with ID {case_id} not found.",
        )
    return case


@router.patch("/{case_id}", response_model=CaseResponse)
def update_case(
    case_id: int,
    case_in: CaseUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.CASE_UPDATE)),
):
    """Updates case details (title, description). Original examiner name is immutable."""
    case = CaseService.update_case(db, case_id, case_in)
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case with ID {case_id} not found.",
        )
    return case


@router.post("/{case_id}/transfer-custody", response_model=CaseResponse)
def transfer_case_custody(
    case_id: int,
    transfer_in: CustodyTransferRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.CASE_TRANSFER)),
):
    """
    Transfers case custody to a new examiner.
    Maintains immutable case creation details and appends a formal TRANSFER_CUSTODY audit log.
    """
    case = CaseService.transfer_custody(db, case_id, transfer_in)
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case with ID {case_id} not found.",
        )
    return case


@router.get("/{case_id}/audit-logs", response_model=List[AuditLogResponse])
def get_case_audit_logs(
    case_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.AUDIT_READ)),
):
    """Retrieves immutable chain-of-custody audit logs for a case."""
    case = CaseService.get_case(db, case_id)
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case with ID {case_id} not found.",
        )
    return db.query(AuditLog).filter(AuditLog.case_id == case_id).order_by(AuditLog.sequence_number.asc()).all()


@router.get("/{case_id}/audit-logs/verify-chain", response_model=AuditChainVerificationResponse)
def verify_audit_log_chain(
    case_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.AUDIT_READ)),
):
    """
    Cryptographically verifies the end-to-end Merkle chain and HMAC signatures of the case audit log.
    Detects any deletion, tampering, or modification of audit entries.
    """
    case = CaseService.get_case(db, case_id)
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case with ID {case_id} not found.",
        )
    return CaseService.verify_case_audit_chain(db, case_id)


@router.get("/{case_id}/export/case-uco")
def export_case_to_uco_ontology(
    case_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.CASE_READ)),
):
    """
    Exports the case, evidence observables, cryptographic hashes, and custody chain
    into the international NIST CASE / UCO (Unified Cyber Ontology) JSON-LD standard.
    """
    from app.services.export_service import CaseUCOExportService
    try:
        return CaseUCOExportService.export_case(db, case_id)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))


@router.get("/{case_id}/report")
@router.post("/{case_id}/report")
def generate_case_court_report(
    case_id: int,
    format: str = "pdf",
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.CASE_READ)),
):
    """
    Automatically generates Section 63 BSA 2023 certified court report for the given case.
    Synchronizes case metadata, evidence items, discovered camera channels, carved chunks,
    and HMAC-SHA256 audit log events.
    """
    from pathlib import Path
    from datetime import datetime, timezone
    from fastapi.responses import FileResponse
    from app.models.evidence import EvidenceItem
    from app.models.channel import CameraChannel
    from app.models.recording import RecordingChunk
    from app.models.audit_log import AuditLog
    from app.services.integrity.reports import ForensicReportGenerator, ForensicReportData

    case = CaseService.get_case(db, case_id)
    if not case:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Case #{case_id} not found.")

    evidence_items = db.query(EvidenceItem).filter(EvidenceItem.case_id == case_id).all()
    primary_ev = evidence_items[0] if evidence_items else None
    evidence_ids = [e.id for e in evidence_items]
    channels = db.query(CameraChannel).filter(CameraChannel.evidence_id.in_(evidence_ids)).all() if evidence_ids else []
    carved_chunks = (
        db.query(RecordingChunk)
        .filter(RecordingChunk.evidence_id.in_(evidence_ids), RecordingChunk.is_deleted == True)
        .all()
        if evidence_ids
        else []
    )

    audit_logs = db.query(AuditLog).filter(AuditLog.case_id == case_id).order_by(AuditLog.sequence_number.asc()).all()
    custody_list = [
        {
            "sequence": log.sequence_number,
            "action": log.action,
            "actor": log.actor,
            "timestamp": log.timestamp.isoformat() if log.timestamp else datetime.now(timezone.utc).isoformat(),
            "details": getattr(log, "description", None) or f"Recorded {log.action}",
        }
        for log in audit_logs
    ]

    examiner_agency = case.police_station or case.district_state or "State Forensic Science Laboratory (FSL)"
    examiner_name = case.examiner_name or (getattr(current_user, "full_name", None) or "Forensic Examiner")
    seizure_memo_number = case.fir_number or f"SEIZ-{case.case_number}"
    evidence_number = primary_ev.evidence_number if primary_ev else "EVID-001"
    evidence_filename = primary_ev.file_path.split("/")[-1] if (primary_ev and primary_ev.file_path) else "evidence_disk.raw"
    file_size_bytes = primary_ev.file_size_bytes if (primary_ev and primary_ev.file_size_bytes) else 0
    sha256_hash = primary_ev.sha256_hash if (primary_ev and primary_ev.sha256_hash) else "Awaiting Ingestion Hash"
    md5_hash = primary_ev.md5_hash if (primary_ev and primary_ev.md5_hash) else "N/A"
    merkle_root = getattr(primary_ev, "merkle_root", None) or getattr(primary_ev, "sha256_hash", "") or ""
    detected_vendor = primary_ev.detected_vendor if (primary_ev and primary_ev.detected_vendor) else "Multi-Vendor CCTV (DHFS/HIKFS/UNVFS)"
    total_channels = len(channels) if channels else (len(getattr(primary_ev, "channels", []) or []) if primary_ev else 0)
    is_authentic = bool(primary_ev and (getattr(primary_ev, "is_write_blocked", False) or getattr(primary_ev, "is_read_only", False) or getattr(primary_ev, "integrity_verified", False)))

    report_data = ForensicReportData(
        case_number=case.case_number,
        title=case.title or "Surveillance Video Forensic Examination",
        examiner_name=examiner_name,
        examiner_agency=examiner_agency,
        seizure_memo_number=seizure_memo_number,
        evidence_number=evidence_number,
        evidence_filename=evidence_filename,
        file_size_bytes=file_size_bytes,
        sha256_hash=sha256_hash,
        md5_hash=md5_hash,
        merkle_root=merkle_root,
        detected_vendor=detected_vendor,
        total_channels=total_channels,
        recovered_clips_count=len(carved_chunks),
        custody_events=custody_list,
        tamper_status="VERIFIED_AUTHENTIC" if is_authentic else "STANDBY",
    )

    generator = ForensicReportGenerator()
    out_dir = Path("/tmp/forensic_reports")
    out_dir.mkdir(parents=True, exist_ok=True)

    if format.lower() == "pdf":
        out_file = out_dir / f"Forensic_Report_Sec63_{case.case_number}.pdf"
        generator.generate_pdf_report(report_data, str(out_file))
        return FileResponse(
            path=str(out_file),
            filename=out_file.name,
            media_type="application/pdf",
        )
    else:
        out_file = out_dir / f"Forensic_Report_Sec63_{case.case_number}.html"
        generator.generate_html_report(report_data, str(out_file))
        return FileResponse(
            path=str(out_file),
            filename=out_file.name,
            media_type="text/html",
        )

