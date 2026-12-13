"""
FastAPI Endpoints for Forensic Integrity, Merkle Proofs, BSA 2023 Court Reports & Tamper Analysis.
"""
from typing import Dict, Any, List, Optional
from pathlib import Path
from fastapi import APIRouter, HTTPException, Depends, Query, Body
from fastapi.responses import FileResponse
from pydantic import BaseModel

from app.api.deps import require_permission
from app.core.rbac import Permission
from app.models.user import User
from app.services.integrity.merkle import (
    build_merkle_tree_from_file,
    verify_inclusion_proof,
    verify_hash_inclusion_proof,
    MerkleInclusionProof,
)
from app.services.integrity.hardware import WriteBlockerGuard
from app.services.integrity.tamper import VideoTamperDetector
from app.services.integrity.entropy import scan_stream_entropy
from app.services.integrity.reports import ForensicReportGenerator, ForensicReportData
from app.services.integrity.time_sync import TrueTimeDriftCorrector, TimeAnchor
from app.parsers.base import ExtractedChunk

router = APIRouter()


class CalculateHashRequest(BaseModel):
    file_path: str
    algorithm: str = "sha256"  # "sha256", "md5", "sha512", "sha3_256", "blake2b", "merkle"


class MerkleProofRequest(BaseModel):
    file_path: str
    block_index: int


class VerifyProofRequest(BaseModel):
    merkle_root: str
    total_blocks: int
    block_index: int
    block_sha256: str
    audit_path: List[Dict[str, str]]
    block_hex: Optional[str] = None
    block_offset_bytes: Optional[int] = 0


class TamperAnalysisRequest(BaseModel):
    file_path: str
    max_gap_seconds: float = 10.0


class EntropyScanRequest(BaseModel):
    file_path: str
    block_size: int = 65536
    max_blocks: int = 500


class CourtReportRequest(BaseModel):
    case_number: str
    title: str
    examiner_name: str
    examiner_agency: str = "State Forensic Science Laboratory (FSL)"
    seizure_memo_number: str = "SEIZ-2026-001"
    evidence_number: str = "EVID-001"
    evidence_filename: str = "evidence_drive.raw"
    file_size_bytes: int = 0
    sha256_hash: str
    md5_hash: str
    merkle_root: Optional[str] = ""
    detected_vendor: str = "Hikvision / Dahua"
    total_channels: int = 4
    recovered_clips_count: int = 0
    report_format: str = "pdf"  # "pdf" or "html"


@router.post("/calculate-hash")
def calculate_file_hash(
    payload: CalculateHashRequest,
    current_user: User = Depends(require_permission(Permission.EVIDENCE_VERIFY)),
):
    """Calculates cryptographic hash of an evidence file using the requested algorithm."""
    import hashlib
    p = Path(payload.file_path).resolve()
    if not p.exists() or not p.is_file():
        raise HTTPException(status_code=404, detail=f"Evidence file not found: {payload.file_path}")

    algo = payload.algorithm.lower().replace("-", "_")
    file_size = p.stat().st_size

    if algo == "merkle":
        tree = build_merkle_tree_from_file(str(p))
        return {
            "algorithm": "4KB_MERKLE_TREE_ROOT",
            "file_path": str(p),
            "file_size_bytes": file_size,
            "hash_value": tree.root,
            "total_blocks": tree.total_blocks,
        }

    hasher_map = {
        "sha256": hashlib.sha256,
        "md5": hashlib.md5,
        "sha512": hashlib.sha512,
        "sha3_256": hashlib.sha3_256,
        "sha3_512": hashlib.sha3_512,
        "blake2b": hashlib.blake2b,
    }

    if algo not in hasher_map:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported algorithm '{payload.algorithm}'. Supported: {list(hasher_map.keys()) + ['merkle']}"
        )

    hasher = hasher_map[algo]()
    with open(p, "rb") as f:
        while chunk := f.read(1024 * 1024):
            hasher.update(chunk)

    return {
        "algorithm": algo.upper(),
        "file_path": str(p),
        "file_size_bytes": file_size,
        "hash_value": hasher.hexdigest(),
    }


@router.post("/merkle-proof")
def generate_block_merkle_proof(
    payload: MerkleProofRequest,
    current_user: User = Depends(require_permission(Permission.EVIDENCE_VERIFY)),
):
    """Builds 4KB block Merkle tree and generates mathematical inclusion proof for court evidence."""
    p = Path(payload.file_path).resolve()
    if not p.exists():
        raise HTTPException(status_code=404, detail=f"Evidence file not found: {payload.file_path}")

    try:
        tree = build_merkle_tree_from_file(str(p))
        proof = tree.get_proof(payload.block_index)
        return {
            "merkle_root": tree.root,
            "total_blocks": tree.total_blocks,
            "block_index": proof.block_index,
            "block_offset_bytes": proof.block_offset_bytes,
            "block_sha256": proof.block_sha256,
            "audit_path": proof.audit_path,
        }
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/verify-merkle-proof")
def verify_block_merkle_proof(
    payload: VerifyProofRequest,
    current_user: User = Depends(require_permission(Permission.EVIDENCE_VERIFY)),
):
    """Mathematically validates a 4KB block inclusion proof against a specified Merkle root."""
    try:
        proof = MerkleInclusionProof(
            block_index=payload.block_index,
            block_offset_bytes=payload.block_offset_bytes or 0,
            block_sha256=payload.block_sha256,
            merkle_root=payload.merkle_root,
            audit_path=payload.audit_path,
            total_blocks=payload.total_blocks,
        )
        if payload.block_hex:
            block_bytes = bytes.fromhex(payload.block_hex)
            is_valid = verify_inclusion_proof(block_bytes, proof)
        else:
            is_valid = verify_hash_inclusion_proof(proof)
        return {"valid": is_valid, "is_valid": is_valid, "merkle_root": payload.merkle_root}
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Verification failed: {e}")


@router.post("/entropy-scan")
def scan_anti_forensic_entropy(
    payload: EntropyScanRequest,
    current_user: User = Depends(require_permission(Permission.EVIDENCE_VERIFY)),
):
    """Computes Shannon entropy across disk blocks to detect zero-wiping and anti-forensic shredding."""
    p = Path(payload.file_path).resolve()
    if not p.exists():
        raise HTTPException(status_code=404, detail=f"Evidence file not found: {payload.file_path}")

    file_size = p.stat().st_size
    with open(p, "rb") as f:
        entropy_map = scan_stream_entropy(
            f, file_size, block_size=payload.block_size, max_blocks=payload.max_blocks
        )
        return {
            "total_blocks_scanned": entropy_map.total_sectors_scanned,
            "zero_wiped_blocks": entropy_map.zero_wiped_sectors_count,
            "video_blocks": entropy_map.video_sectors_count,
            "wiped_percentage": entropy_map.wiped_percentage,
            "blocks": [
                {
                    "offset": b.byte_offset,
                    "entropy": b.entropy,
                    "classification": b.classification,
                }
                for b in entropy_map.blocks[:100]  # Sample first 100 blocks
            ],
        }


@router.get("/hardware-guard")
def check_write_blocker_status(
    path: str = Query(..., description="Target device or image path"),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_READ)),
):
    """Inspects OS mount flags and validates hardware read-only protection."""
    status = WriteBlockerGuard.is_read_only_mount(path)
    return {
        "is_read_only": status.is_read_only,
        "mount_point": status.mount_point,
        "device_path": status.device_path,
        "filesystem_type": status.filesystem_type,
        "details": status.details,
    }


@router.post("/generate-court-report")
def generate_court_report(
    payload: CourtReportRequest,
    current_user: User = Depends(require_permission(Permission.CASE_READ)),
):
    """Generates Section 63 BSA 2023 compliant PDF / HTML Forensic Report with QR Code Seal."""
    generator = ForensicReportGenerator()
    report_data = ForensicReportData(
        case_number=payload.case_number,
        title=payload.title,
        examiner_name=payload.examiner_name,
        examiner_agency=payload.examiner_agency,
        seizure_memo_number=payload.seizure_memo_number,
        evidence_number=payload.evidence_number,
        evidence_filename=payload.evidence_filename,
        file_size_bytes=payload.file_size_bytes,
        sha256_hash=payload.sha256_hash,
        md5_hash=payload.md5_hash,
        merkle_root=payload.merkle_root or "",
        detected_vendor=payload.detected_vendor,
        total_channels=payload.total_channels,
        recovered_clips_count=payload.recovered_clips_count,
    )

    out_dir = Path("/tmp/forensic_reports")
    out_dir.mkdir(parents=True, exist_ok=True)

    if payload.report_format.lower() == "pdf":
        out_file = out_dir / f"BSA_Sec63_Report_{payload.case_number}.pdf"
        generator.generate_pdf_report(report_data, str(out_file))
        return FileResponse(
            path=str(out_file),
            filename=out_file.name,
            media_type="application/pdf",
        )
    else:
        out_file = out_dir / f"BSA_Sec63_Report_{payload.case_number}.html"
        generator.generate_html_report(report_data, str(out_file))
        return FileResponse(
            path=str(out_file),
            filename=out_file.name,
            media_type="text/html",
        )
