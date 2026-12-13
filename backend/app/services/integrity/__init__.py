"""
Forensic Integrity Services Package
Provides cryptographic streaming hashing, manifest generation/verification,
Merkle custody & inclusion proofs, Section 63 BSA PDF report generation,
video tamper detection, RTC drift synchronizer, and anti-forensic entropy scanning.
"""
from app.services.integrity.hashing import (
    CHUNK_SIZE,
    calculate_sha256,
    calculate_md5,
    calculate_both,
    calculate_derived_hash,
    verify_hash,
)
from app.services.integrity.manifest import (
    generate_manifest,
    save_manifest,
    load_manifest,
    verify_manifest,
)
from app.services.integrity.custody import (
    CUSTODY_ACTIONS,
    record_custody_event,
    get_custody_chain,
)
from app.services.integrity.merkle import (
    BLOCK_SIZE_4KB,
    MerkleTree,
    MerkleInclusionProof,
    build_merkle_tree_from_stream,
    build_merkle_tree_from_file,
    verify_inclusion_proof,
    verify_hash_inclusion_proof,
)
from app.services.integrity.hardware import (
    WriteBlockerGuard,
    MountStatus,
)
from app.services.integrity.tamper import (
    VideoTamperDetector,
    TamperReport,
    TamperAnomaly,
)
from app.services.integrity.time_sync import (
    TrueTimeDriftCorrector,
    TimeAnchor,
    DriftCalibrationResult,
)
from app.services.integrity.entropy import (
    calculate_shannon_entropy,
    scan_stream_entropy,
    DiskEntropyMap,
    SectorEntropyBlock,
)
from app.services.integrity.reports import (
    ForensicReportGenerator,
    ForensicReportData,
)

__all__ = [
    # Hashing
    "CHUNK_SIZE",
    "calculate_sha256",
    "calculate_md5",
    "calculate_both",
    "calculate_derived_hash",
    "verify_hash",
    # Manifest
    "generate_manifest",
    "save_manifest",
    "load_manifest",
    "verify_manifest",
    # Custody
    "CUSTODY_ACTIONS",
    "record_custody_event",
    "get_custody_chain",
    # Merkle Proofs
    "BLOCK_SIZE_4KB",
    "MerkleTree",
    "MerkleInclusionProof",
    "build_merkle_tree_from_stream",
    "build_merkle_tree_from_file",
    "verify_inclusion_proof",
    "verify_hash_inclusion_proof",
    # Hardware Guard
    "WriteBlockerGuard",
    "MountStatus",
    # Tamper Detection
    "VideoTamperDetector",
    "TamperReport",
    "TamperAnomaly",
    # Time Drift
    "TrueTimeDriftCorrector",
    "TimeAnchor",
    "DriftCalibrationResult",
    # Entropy Scanner
    "calculate_shannon_entropy",
    "scan_stream_entropy",
    "DiskEntropyMap",
    "SectorEntropyBlock",
    # Court Reports
    "ForensicReportGenerator",
    "ForensicReportData",
]
