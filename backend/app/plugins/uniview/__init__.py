"""
Uniview & Hanwha Wisenet Phase 2 Vendor Plugin Package
Exports filesystem constants, signatures, timestamp helpers, and the full Uniview parser plugin.
"""
from typing import List
from app.plugins.uniview.parser import (
    UniviewParser,
    decode_uniview_timestamp,
)

VENDOR: str = "Uniview / Hanwha"
FILESYSTEM: str = "UNVFS"
MAGIC_BYTES: List[bytes] = [b"UNVF", b"UNVS", b"WST1"]

__all__ = [
    "VENDOR",
    "FILESYSTEM",
    "MAGIC_BYTES",
    "UniviewParser",
    "decode_uniview_timestamp",
]
