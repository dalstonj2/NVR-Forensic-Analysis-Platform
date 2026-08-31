"""
Hikvision Phase 2 Vendor Plugin Stub
Defines filesystem constants and magic byte signatures for Hikvision HIKFS surveillance storage.
"""
from typing import List

VENDOR: str = "Hikvision"
FILESYSTEM: str = "HIKFS"
MAGIC_BYTES: List[bytes] = [b"HIKF", b"HKVS"]

__all__ = ["VENDOR", "FILESYSTEM", "MAGIC_BYTES"]
