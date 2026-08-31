"""
CP Plus Phase 2 Vendor Plugin Stub
Defines filesystem constants and magic byte signatures for CP Plus surveillance systems (OEM Dahua DHFS).
"""
from typing import List

VENDOR: str = "CP Plus"
FILESYSTEM: str = "DHFS"
MAGIC_BYTES: List[bytes] = [b"DHAV"]

__all__ = ["VENDOR", "FILESYSTEM", "MAGIC_BYTES"]
