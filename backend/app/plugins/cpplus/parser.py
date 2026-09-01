"""
CP Plus DHFS / DHAV Forensic Vendor Parser Plugin
Implements deep CP Plus OEM filesystem and stream extraction, PTS synchronization,
and deleted video carving.
"""
from typing import BinaryIO, List, Optional, Generator
from pathlib import Path

from app.parsers.base import ChannelInfo, ExtractedChunk
from app.parsers.registry import register_parser
from app.schemas.parser import DetectionResult, ParserInfo
from app.plugins.dahua.parser import DahuaDHFSPlugin, decode_dahua_timestamp, encode_dahua_timestamp


@register_parser
class CPPlusDHFSPlugin(DahuaDHFSPlugin):
    """
    Forensic Plugin for CP Plus CCTV surveillance systems (OEM Dahua DHFS/DHAV).
    Customized for CP Plus signature markers and channel indexing.
    """

    MAGIC_CPPL = b"CPPL"
    MAGIC_DHAV = b"DHAV"
    MAGIC_DHFS = b"DHFS"

    @property
    def info(self) -> ParserInfo:
        return ParserInfo(
            name="CP Plus (DHFS/DHAV)",
            version="2.0.0",
            supported_vendors=["CP Plus", "CP Plus Indigo", "CP Plus Orange"],
            supported_filesystems=["DHFS", "CP-DHFS", "DHAV Stream"],
            description="Deep forensic parser for CP Plus surveillance systems (OEM Dahua DHFS architecture).",
            can_carve_deleted=True,
        )

    @property
    def signatures(self) -> List[bytes]:
        return [self.MAGIC_CPPL, self.MAGIC_DHAV, self.MAGIC_DHFS]

    def probe(self, stream: BinaryIO, file_size: int) -> DetectionResult:
        stream.seek(0)
        sample = stream.read(min(65536 * 2, file_size))

        has_cppl = self.MAGIC_CPPL in sample
        has_dhfs = self.MAGIC_DHFS in sample
        dhav_count = sample.count(self.MAGIC_DHAV)

        if has_cppl or (has_dhfs and not has_cppl and dhav_count > 0):
            confidence = 98 if has_cppl else 88
            channels = self.parse_channels(stream, file_size)

            return DetectionResult(
                detected=True,
                vendor_name="CP Plus",
                filesystem_type="CP-DHFS" if has_cppl else "DHFS (CP Plus OEM)",
                confidence_score=confidence,
                matched_signature="CPPL" if has_cppl else "DHAV",
                total_channels_detected=len(channels),
                details={
                    "has_cppl_signature": has_cppl,
                    "dhav_frame_count": dhav_count,
                    "channel_numbers": [c.channel_number for c in channels],
                },
            )

        return DetectionResult(
            detected=False,
            vendor_name="CP Plus",
            filesystem_type="Unknown",
            confidence_score=0,
        )
