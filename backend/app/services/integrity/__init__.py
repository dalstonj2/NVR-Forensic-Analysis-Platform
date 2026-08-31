"""
Forensic Integrity Services Package
Provides cryptographic streaming hashing, manifest generation/verification,
and tamper-evident Merkle chain-of-custody tracking.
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
]

