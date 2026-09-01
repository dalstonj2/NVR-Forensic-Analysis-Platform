"""
CP Plus Phase 2 Vendor Plugin Package
Exports filesystem constants, signatures, timestamp helpers, and the full CP Plus DHFS parser plugin.
"""
from typing import List
from app.plugins.cpplus.parser import (
    CPPlusDHFSPlugin,
    decode_dahua_timestamp,
    encode_dahua_timestamp,
)

VENDOR: str = "CP Plus"
FILESYSTEM: str = "DHFS"
MAGIC_BYTES: List[bytes] = [b"CPPL", b"DHFS", b"DHAV"]

__all__ = [
    "VENDOR",
    "FILESYSTEM",
    "MAGIC_BYTES",
    "CPPlusDHFSPlugin",
    "decode_dahua_timestamp",
    "encode_dahua_timestamp",
]
