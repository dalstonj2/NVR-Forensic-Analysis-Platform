import struct
from datetime import datetime, timezone, timedelta
from typing import BinaryIO, List, Optional, Generator, Dict, Any
from pathlib import Path

from app.parsers.base import BaseDVRParser, ChannelInfo, ExtractedChunk
from app.parsers.registry import register_parser
from app.schemas.parser import DetectionResult, ParserInfo
from app.core.logging import audit_logger


def decode_dahua_timestamp(raw_val: int) -> datetime:
    """
    Decodes Dahua 32-bit packed timestamp or UNIX timestamp.
    Packed 32-bit format:
      - bits 26-31 (6 bits): Year offset from 2000
      - bits 22-25 (4 bits): Month (1-12)
      - bits 17-21 (5 bits): Day (1-31)
      - bits 12-16 (5 bits): Hour (0-23)
      - bits 6-11  (6 bits): Minute (0-59)
      - bits 0-5   (6 bits): Second (0-59)
    """
    # 1. Try Dahua packed bitfields first
    year = ((raw_val >> 26) & 0x3F) + 2000
    month = (raw_val >> 22) & 0x0F
    day = (raw_val >> 17) & 0x1F
    hour = (raw_val >> 12) & 0x1F
    minute = (raw_val >> 6) & 0x3F
    second = raw_val & 0x3F

    if 2000 <= year <= 2050 and 1 <= month <= 12 and 1 <= day <= 31 and hour < 24 and minute < 60 and second < 60:
        return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    
    # 2. Check if standard UNIX timestamp (between 2000 and 2040)
    if 946684800 <= raw_val <= 2208988800:
        return datetime.fromtimestamp(raw_val, tz=timezone.utc)
    
    # Fallback to current time if corrupted
    return datetime.now(timezone.utc)


def encode_dahua_timestamp(dt: datetime) -> int:
    """Encodes datetime into Dahua 32-bit packed timestamp."""
    year_offset = max(0, dt.year - 2000) & 0x3F
    month = dt.month & 0x0F
    day = dt.day & 0x1F
    hour = dt.hour & 0x1F
    minute = dt.minute & 0x3F
    second = dt.second & 0x3F
    return (year_offset << 26) | (month << 22) | (day << 17) | (hour << 12) | (minute << 6) | second


@register_parser
class DahuaDHFSParser(BaseDVRParser):
    """Forensic Parser for Dahua & CP Plus DHFS/DHAV surveillance filesystems."""

    MAGIC_DHFS = b"DHFS"
    MAGIC_DHAV = b"DHAV"

    @property
    def info(self) -> ParserInfo:
        return ParserInfo(
            name="Dahua/CP Plus (DHFS/DHAV)",
            version="1.0.0",
            supported_vendors=["Dahua", "CP Plus", "MaxxDVR"],
            supported_filesystems=["DHFS", "DHFS4.1", "DHAV"],
            description="Parser for Dahua and CP Plus DHFS filesystems and DHAV stream frames.",
            can_carve_deleted=True,
        )

    @property
    def signatures(self) -> List[bytes]:
        return [self.MAGIC_DHFS, self.MAGIC_DHAV]

    def probe(self, stream: BinaryIO, file_size: int) -> DetectionResult:
        stream.seek(0)
        # Check first 64KB for DHFS superblock or DHAV frames
        header_sample = stream.read(min(65536, file_size))
        
        has_dhfs = self.MAGIC_DHFS in header_sample
        dhav_count = header_sample.count(self.MAGIC_DHAV)

        if has_dhfs or dhav_count > 0:
            confidence = 95 if has_dhfs else min(90, 50 + dhav_count * 10)
            
            # Detect channels from initial scan
            channels = self.parse_channels(stream, file_size)
            
            return DetectionResult(
                detected=True,
                vendor_name="Dahua/CP Plus (DHFS/DHAV)",
                filesystem_type="DHFS" if has_dhfs else "DHAV Stream",
                confidence_score=confidence,
                matched_signature="DHFS" if has_dhfs else "DHAV",
                total_channels_detected=len(channels),
                details={
                    "has_dhfs_superblock": has_dhfs,
                    "dhav_frame_sample_count": dhav_count,
                    "channel_numbers": [c.channel_number for c in channels],
                }
            )

        return DetectionResult(
            detected=False,
            vendor_name="Dahua/CP Plus (DHFS/DHAV)",
            filesystem_type="Unknown",
            confidence_score=0,
        )

    def parse_channels(self, stream: BinaryIO, file_size: int) -> List[ChannelInfo]:
        stream.seek(0)
        channels_found = set()

        # 1. Check Superblock header in sector 0
        header = stream.read(512)
        if len(header) >= 32 and (header.startswith(self.MAGIC_DHFS) or header.startswith(b"CPPL")):
            total_ch = struct.unpack_from("<I", header, 16)[0]
            if 1 <= total_ch <= 64:
                return [
                    ChannelInfo(channel_number=ch, name=f"Camera {ch:02d}", codec="H.264", resolution="1920x1080", fps=25)
                    for ch in range(1, total_ch + 1)
                ]

        # 2. Scan first 1MB for DHAV frame headers to identify active channels
        stream.seek(0)
        scan_size = min(1048576, file_size)
        data = stream.read(scan_size)
        
        pos = 0
        while True:
            idx = data.find(self.MAGIC_DHAV, pos)
            if idx == -1 or idx + 16 > len(data):
                break
            
            b4 = data[idx + 4]
            b5 = data[idx + 5]
            frame_types = {0xFD, 0xFC, 0xFE, 0xF0, 0xFA, 0x01, 0x02}
            if b4 in frame_types:
                ch_num = (b5 & 0x3F) + 1
            elif b5 in frame_types:
                ch_num = (b4 & 0x3F) + 1
            else:
                ch_num = (b4 & 0x3F) + 1

            if 1 <= ch_num <= 64:
                channels_found.add(ch_num)
            
            pos = idx + 4

        if not channels_found:
            channels_found.add(1)

        return [
            ChannelInfo(channel_number=ch, name=f"Camera {ch:02d}", codec="H.264", resolution="1920x1080", fps=25)
            for ch in sorted(channels_found)
        ]

    def extract_recordings(
        self, stream: BinaryIO, file_size: int, output_dir: Optional[Path] = None
    ) -> Generator[ExtractedChunk, None, None]:
        """
        Parses active DHAV frames and aggregates continuous sequences into ExtractedChunk objects.
        """
        stream.seek(0)
        chunk_size = 1024 * 1024  # 1MB buffer
        offset = 0
        
        current_chunks: Dict[int, Dict[str, Any]] = {}  # channel -> current chunk builder

        while offset < file_size:
            stream.seek(offset)
            buffer = stream.read(chunk_size)
            if not buffer:
                break
            
            pos = 0
            while True:
                idx = buffer.find(self.MAGIC_DHAV, pos)
                if idx == -1 or idx + 16 > len(buffer):
                    break
                
                abs_offset = offset + idx
                frame_type = buffer[idx + 4]
                channel_num = buffer[idx + 5] + 1
                
                # Check for length and timestamp
                # Structure: [DHAV (4)] [type (1)] [channel (1)] [seq (2)] [length (4)] [timestamp (4)]
                if idx + 16 <= len(buffer):
                    length, raw_time = struct.unpack_from("<II", buffer, idx + 8)
                    dt = decode_dahua_timestamp(raw_time)
                    
                    # If this channel has an open chunk, update or close it
                    if channel_num in current_chunks:
                        active = current_chunks[channel_num]
                        # If gap > 5 seconds, finalize previous chunk and start new
                        if (dt - active["end_time"]).total_seconds() > 5 or (abs_offset - active["last_offset"] > 10 * 1024 * 1024):
                            yield ExtractedChunk(
                                channel_number=active["channel_number"],
                                start_time=active["start_time"],
                                end_time=active["end_time"],
                                duration_seconds=max(1.0, (active["end_time"] - active["start_time"]).total_seconds()),
                                byte_offset=active["byte_offset"],
                                size_bytes=active["size_bytes"],
                                sector_start=active["byte_offset"] // 512,
                                sector_count=(active["size_bytes"] + 511) // 512,
                                is_deleted=False,
                                carve_method="DHAV_STREAM_PARSER",
                                codec="H.264"
                            )
                            current_chunks[channel_num] = {
                                "channel_number": channel_num,
                                "start_time": dt,
                                "end_time": dt,
                                "byte_offset": abs_offset,
                                "last_offset": abs_offset,
                                "size_bytes": length if length > 0 else 512,
                            }
                        else:
                            active["end_time"] = max(active["end_time"], dt)
                            active["last_offset"] = abs_offset
                            active["size_bytes"] += length if length > 0 else 512
                    else:
                        current_chunks[channel_num] = {
                            "channel_number": channel_num,
                            "start_time": dt,
                            "end_time": dt,
                            "byte_offset": abs_offset,
                            "last_offset": abs_offset,
                            "size_bytes": length if length > 0 else 512,
                        }

                pos = idx + 4
            
            offset += max(1, chunk_size - 64)

        # Flush remaining chunks
        for active in current_chunks.values():
            yield ExtractedChunk(
                channel_number=active["channel_number"],
                start_time=active["start_time"],
                end_time=active["end_time"],
                duration_seconds=max(1.0, (active["end_time"] - active["start_time"]).total_seconds()),
                byte_offset=active["byte_offset"],
                size_bytes=active["size_bytes"],
                sector_start=active["byte_offset"] // 512,
                sector_count=(active["size_bytes"] + 511) // 512,
                is_deleted=False,
                carve_method="DHAV_STREAM_PARSER",
                codec="H.264"
            )

    def carve_deleted(
        self, stream: BinaryIO, file_size: int, output_dir: Optional[Path] = None
    ) -> Generator[ExtractedChunk, None, None]:
        """
        Scans for orphaned DHAV frames flagged as deleted or located in unallocated sectors.
        """
        stream.seek(0)
        # Scan specifically looking for DHAV frame headers with deletion markers or in unindexed sectors
        # For prototype carver, we scan every 512-byte sector boundary
        sector_size = 512
        offset = 0
        
        while offset < file_size:
            stream.seek(offset)
            sector_data = stream.read(sector_size)
            if not sector_data or len(sector_data) < 16:
                break
            
            if sector_data.startswith(self.MAGIC_DHAV):
                # Found a DHAV frame header at sector start
                frame_type = sector_data[4]
                channel_num = sector_data[5] + 1
                length, raw_time = struct.unpack_from("<II", sector_data, 8)
                dt = decode_dahua_timestamp(raw_time)
                
                # If frame_type is flagged (0xFE = deleted flag in some Dahua builds) or unallocated
                if frame_type in (0xFE, 0xFD):
                    yield ExtractedChunk(
                        channel_number=channel_num if 1 <= channel_num <= 64 else 1,
                        start_time=dt,
                        end_time=dt + timedelta(seconds=1),
                        duration_seconds=1.0,
                        byte_offset=offset,
                        size_bytes=min(length if length > 0 else sector_size, file_size - offset),
                        sector_start=offset // sector_size,
                        sector_count=max(1, (length + sector_size - 1) // sector_size),
                        is_deleted=True,
                        carve_method="DHAV_SECTOR_CARVER",
                        codec="H.264"
                    )
            
            offset += sector_size
