"""
DVR/NVR Forensic SDK — Deleted Frame Recovery Helpers
Provides signatures and sector scanning routines for locating overwritten/deleted media.
"""
from typing import BinaryIO, Dict, List, Optional

# Standard Vendor Deletion Byte Markers (4-byte sequences)
DELETION_MARKER_DAHUA: bytes = b"\xfe\xfe\xfe\xfe"
DELETION_MARKER_HIKVISION: bytes = b"\xff\xff\xff\xff"
DELETION_MARKER_GENERIC: bytes = b"\x00\x00\x00\x00"

DELETION_MARKERS: Dict[str, bytes] = {
    "dahua": DELETION_MARKER_DAHUA,
    "hikvision": DELETION_MARKER_HIKVISION,
    "generic": DELETION_MARKER_GENERIC,
}

# Standard NAL Unit Start Codes
H264_START_CODE_4BYTE: bytes = b"\x00\x00\x00\x01"
H264_START_CODE_3BYTE: bytes = b"\x00\x00\x01"
H265_START_CODE_4BYTE: bytes = b"\x00\x00\x00\x01"


def scan_for_deleted_sectors(
    stream: BinaryIO,
    marker: bytes,
    sector_size: int = 512,
    max_sectors: Optional[int] = None,
) -> List[int]:
    """
    Scans the stream sector-by-sector for regions starting with or containing a deletion marker.

    Args:
        stream: Seekable binary input stream.
        marker: Deletion marker bytes sequence (e.g. 0xFE*4 or 0xFF*4).
        sector_size: Physical sector size in bytes (default 512).
        max_sectors: Optional limit on the number of sectors to inspect.

    Returns:
        List of 0-based sector indices identified as matching the deletion pattern.
    """
    if not marker:
        return []

    current_pos = stream.tell()
    stream.seek(0, 2)
    total_bytes = stream.tell()
    stream.seek(0)

    total_sectors = total_bytes // sector_size
    if max_sectors is not None:
        total_sectors = min(total_sectors, max_sectors)

    deleted_sectors: List[int] = []

    try:
        for sec_idx in range(total_sectors):
            stream.seek(sec_idx * sector_size)
            chunk = stream.read(sector_size)
            if not chunk:
                break
            if chunk.startswith(marker) or marker in chunk:
                deleted_sectors.append(sec_idx)
        return deleted_sectors
    finally:
        stream.seek(current_pos)
