"""
Dahua Phase 2 Vendor Plugin Stub
Defines filesystem constants and magic byte signatures for Dahua DHFS surveillance storage.
"""
from typing import List

VENDOR: str = "Dahua"
FILESYSTEM: str = "DHFS"
MAGIC_BYTES: List[bytes] = [b"DHAV", b"\x44\x48\x41\x56"]

__all__ = ["VENDOR", "FILESYSTEM", "MAGIC_BYTES"]
