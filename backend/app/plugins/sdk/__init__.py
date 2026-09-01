"""
DVR/NVR Forensic SDK Public Interface
Exportable components for developing and registering Phase 2 vendor parser plugins,
high-speed parallel carving, audio demuxing, and fragmented stream reassembly.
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
from app.plugins.sdk.parallel_carver import (
    ParallelCarver,
    CarveStats,
)
from app.plugins.sdk.reassembly import (
    FragmentDescriptor,
    ReassembledStream,
    correlate_and_sort_fragments,
    reassemble_fragments_to_chunks,
)
from app.plugins.sdk.triage import (
    QuickTriageCarver,
)
from app.plugins.sdk.audio_demuxer import (
    InterleavedAudioDemuxer,
    AudioPacket,
)
from app.plugins.sdk.bitstream_repair import (
    repair_orphan_h264_stream,
    has_h264_sps_pps,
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
    # Phase 2 Parallel Carver & Reassembly
    "ParallelCarver",
    "CarveStats",
    "FragmentDescriptor",
    "ReassembledStream",
    "correlate_and_sort_fragments",
    "reassemble_fragments_to_chunks",
    "QuickTriageCarver",
    "InterleavedAudioDemuxer",
    "AudioPacket",
    "repair_orphan_h264_stream",
    "has_h264_sps_pps",
]
