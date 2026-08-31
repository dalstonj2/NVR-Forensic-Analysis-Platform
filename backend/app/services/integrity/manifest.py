"""
Evidence Manifest Module
Produces and verifies standardized JSON manifest receipts that accompany
evidence throughout the chain of custody.
"""
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Union
from app.services.integrity.hashing import calculate_both, verify_hash

PathLike = Union[str, Path]


def _utc_now_iso() -> str:
    """Return the current UTC time in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def _coerce_iso_datetime(value: Optional[Union[str, datetime]]) -> str:
    """Convert optional datetime-like input into an ISO-8601 timestamp."""
    if value is None:
        return _utc_now_iso()
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.isoformat()
    return str(value)


def generate_manifest(
    evidence_id: Union[int, str],
    file_path: PathLike,
    acquired_at: Optional[Union[str, datetime]] = None,
    source: Optional[str] = None,
    examiner: Optional[str] = None,
    status: str = "PRESERVED",
) -> Dict[str, Any]:
    """
    Generates a cryptographic evidence manifest dictionary.
    
    Args:
        evidence_id: Unique evidence identifier (e.g. 'EVD-001' or integer ID).
        file_path: Path to the target evidence file on disk.
        acquired_at: Optional datetime or ISO string of physical acquisition.
        source: Acquisition origin/location description.
        examiner: Name or ID of the investigating forensic examiner.
        status: Preservation status string (default 'PRESERVED').
        
    Returns:
        Dictionary containing file metadata, timestamps, and hashes.
        
    Raises:
        FileNotFoundError: If the evidence file does not exist.
    """
    path = Path(file_path).resolve()
    if not path.is_file():
        raise FileNotFoundError(f"Evidence file not found: {file_path}")

    md5_hash, sha256_hash = calculate_both(path)
    file_size = path.stat().st_size
    now_iso = _utc_now_iso()

    return {
        "evidence_id": str(evidence_id),
        "filename": path.name,
        "file_path": str(path),
        "size_bytes": file_size,
        "sha256": sha256_hash,
        "md5": md5_hash,
        "acquired_at": _coerce_iso_datetime(acquired_at) if acquired_at else now_iso,
        "manifest_generated_at": now_iso,
        "source": source or "Unknown",
        "examiner": examiner or "System",
        "status": status,
        "is_read_only": True,
    }


def save_manifest(manifest: Dict[str, Any], output_path: PathLike) -> str:
    """
    Serializes and saves a manifest dictionary as a JSON file.
    
    Args:
        manifest: The manifest dictionary to save.
        output_path: Target file path (e.g. '/path/to/evidence.raw.manifest.json').
        
    Returns:
        String of the saved output path.
    """
    out_path = Path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, ensure_ascii=False)
    return str(out_path)


def load_manifest(manifest_path: PathLike) -> Dict[str, Any]:
    """
    Loads and parses an evidence manifest JSON file from disk.
    
    Args:
        manifest_path: Path to the .manifest.json file.
        
    Returns:
        Parsed manifest dictionary.
        
    Raises:
        FileNotFoundError: If the manifest file is not found.
        json.JSONDecodeError: If the manifest JSON is corrupted.
    """
    path = Path(manifest_path)
    if not path.is_file():
        raise FileNotFoundError(f"Manifest file not found: {manifest_path}")

    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("Evidence manifest must contain a JSON object.")
    return data


def verify_manifest(
    manifest_path: PathLike,
    evidence_file_path: Optional[PathLike] = None,
) -> bool:
    """
    Re-hashes the underlying evidence file and verifies its SHA-256 against
    the baseline hash recorded in the manifest.
    
    Args:
        manifest_path: Path to the .manifest.json file.
        evidence_file_path: Optional override path to the evidence file. If None,
                           uses the 'file_path' stored in the manifest.
                           
    Returns:
        True if current file hash matches the manifest baseline; False otherwise.
    """
    try:
        manifest = load_manifest(manifest_path)
    except (FileNotFoundError, json.JSONDecodeError, ValueError, OSError):
        return False

    expected_sha256 = manifest.get("sha256")
    target_path = evidence_file_path or manifest.get("file_path")
    if not target_path or not expected_sha256:
        return False

    return verify_hash(target_path, expected_sha256)

