"""
Hikvision Phase 2 Vendor Plugin Package
Exports filesystem constants, signatures, timestamp helpers, and the full Hikvision HIKFS/HKVS parser plugin.
"""
from typing import List
from app.plugins.hikvision.parser import (
    HikvisionHIKFSPlugin,
    decode_hikvision_timestamp,
    encode_hikvision_timestamp,
)

VENDOR: str = "Hikvision"
FILESYSTEM: str = "HIKFS"
MAGIC_BYTES: List[bytes] = [b"HIKF", b"HKVS", b"HKFS", b"IFS5"]

__all__ = [
    "VENDOR",
    "FILESYSTEM",
    "MAGIC_BYTES",
    "HikvisionHIKFSPlugin",
    "decode_hikvision_timestamp",
    "encode_hikvision_timestamp",
]
