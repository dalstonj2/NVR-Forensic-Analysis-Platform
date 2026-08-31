from pathlib import Path
from typing import List
from fastapi import APIRouter, HTTPException, Query
from app.parsers.registry import registry
from app.schemas.parser import ParserInfo, DetectionResult

router = APIRouter()


@router.get("/", response_model=List[ParserInfo])
def list_supported_parsers():
    """Lists all registered DVR/NVR filesystem and stream parser plugins."""
    return registry.list_parsers()


@router.get("/probe-file", response_model=List[DetectionResult])
def probe_raw_file(file_path: str = Query(..., description="Absolute path to disk image or raw stream")):
    """Runs all parser probes directly against any raw file on disk."""
    path = Path(file_path)
    if not path.exists() or not path.is_file():
        raise HTTPException(status_code=404, detail=f"File not found: {file_path}")

    file_size = path.stat().st_size
    with open(path, "rb") as f:
        return registry.probe_all(f, file_size)
