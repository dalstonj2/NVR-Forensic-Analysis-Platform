"""
DVR/NVR Forensic SDK Public Interface
Exportable components for developing and registering Phase 2 vendor parser plugins.
"""
from app.plugins.sdk.base import (
    BaseDVRParser,
    ChannelInfo,
    ExtractedChunk,
    DetectionResult,
    ParserInfo,
    register_parser,
    registry,
    ParserRegistry,
)
from app.plugins.sdk.detector import (
    read_sector,
    scan_for_magic,
    score_signatures,
)
from app.plugins.sdk.extractor import (
    extract_bytes_to_file,
)
from app.plugins.sdk.recovery import (
    DELETION_MARKER_DAHUA,
    DELETION_MARKER_HIKVISION,
    DELETION_MARKER_GENERIC,
    DELETION_MARKERS,
    H264_START_CODE_4BYTE,
    H264_START_CODE_3BYTE,
    H265_START_CODE_4BYTE,
    scan_for_deleted_sectors,
)

__all__ = [
    # Base Abstractions & Registry
    "BaseDVRParser",
    "ChannelInfo",
    "ExtractedChunk",
    "DetectionResult",
    "ParserInfo",
    "register_parser",
    "registry",
    "ParserRegistry",
    # Detector Helpers
    "read_sector",
    "scan_for_magic",
    "score_signatures",
    # Extractor Helpers
    "extract_bytes_to_file",
    # Recovery Helpers & Constants
    "DELETION_MARKER_DAHUA",
    "DELETION_MARKER_HIKVISION",
    "DELETION_MARKER_GENERIC",
    "DELETION_MARKERS",
    "H264_START_CODE_4BYTE",
    "H264_START_CODE_3BYTE",
    "H265_START_CODE_4BYTE",
    "scan_for_deleted_sectors",
]
