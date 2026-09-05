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
    """Lists recent immutable audit logs across all cases."""
    return CaseService.list_all_audit_logs(db, skip=skip, limit=limit)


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
