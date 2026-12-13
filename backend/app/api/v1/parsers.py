import io
from pathlib import Path
from typing import List
from fastapi import APIRouter, Depends, HTTPException, Query, UploadFile, File
from app.parsers.registry import registry
from app.schemas.parser import ParserInfo, DetectionResult
from app.services.evidence_service import EvidenceService
from app.api.deps import require_permission
from app.core.rbac import Permission
from app.models.user import User

router = APIRouter()


@router.get("/", response_model=List[ParserInfo])
def list_supported_parsers(
    current_user: User = Depends(require_permission(Permission.EVIDENCE_READ)),
):
    """Lists all registered DVR/NVR filesystem and stream parser plugins."""
    return registry.list_parsers()


@router.get("/probe-file", response_model=List[DetectionResult])
def probe_raw_file(
    file_path: str = Query(..., description="Absolute path, relative path, or filename to disk image or raw stream"),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_PARSE)),
):
    """Runs all parser probes directly against any raw file on disk."""
    try:
        path = EvidenceService.validate_evidence_path(file_path)
    except PermissionError as pe:
        raise HTTPException(status_code=403, detail=str(pe))
    except Exception:
        path = Path(file_path)

    if not path.exists() or not path.is_file():
        raise HTTPException(status_code=404, detail=f"Evidence file not found: {file_path}")

    file_size = path.stat().st_size
    with open(path, "rb") as f:
        return registry.probe_all(f, file_size)


@router.post("/probe-upload", response_model=List[DetectionResult])
async def probe_uploaded_file(
    file: UploadFile = File(...),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_PARSE)),
):
    """Runs parser probes against an uploaded file or file slice."""
    try:
        content = await file.read()
        file_size = len(content)
        stream = io.BytesIO(content)
        return registry.probe_all(stream, file_size)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to probe file upload: {str(e)}")
