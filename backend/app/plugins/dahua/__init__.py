"""
Dahua Phase 2 Vendor Plugin Package
Exports filesystem constants, signatures, timestamp helpers, and the full Dahua DHFS/DHAV parser plugin.
"""
from typing import List
from app.plugins.dahua.parser import (
    DahuaDHFSPlugin,
    decode_dahua_timestamp,
    encode_dahua_timestamp,
)

VENDOR: str = "Dahua"
FILESYSTEM: str = "DHFS"
MAGIC_BYTES: List[bytes] = [b"DHFS", b"DHAV"]

__all__ = [
    "VENDOR",
    "FILESYSTEM",
    "MAGIC_BYTES",
    "DahuaDHFSPlugin",
    "decode_dahua_timestamp",
    "encode_dahua_timestamp",
]
