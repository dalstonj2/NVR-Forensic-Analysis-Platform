import struct
from datetime import datetime, timezone, timedelta
from typing import BinaryIO, List, Optional, Generator, Dict, Any
from pathlib import Path

from app.parsers.base import BaseDVRParser, ChannelInfo, ExtractedChunk
from app.parsers.registry import register_parser
from app.schemas.parser import DetectionResult, ParserInfo
from app.core.logging import audit_logger


@register_parser
class HikvisionHIKFSParser(BaseDVRParser):
    """Forensic Parser for Hikvision HIKFS/IFS surveillance filesystems."""

    MAGIC_HIKF = b"HIKF"
    MAGIC_HKFS = b"HKFS"
    MAGIC_HKVS = b"HKVS"
    MAGIC_IFS = b"IFS5"
    MAGIC_HIKVISION = b"HIKVISION@HANGZHOU"
    MAGIC_HIK_DATE = b"HIK.2011"

    @property
    def info(self) -> ParserInfo:
        return ParserInfo(
            name="Hikvision (HIKFS/IFS)",
            version="1.0.0",
            supported_vendors=["Hikvision", "Ezviz", "HiLook"],
            supported_filesystems=["HIKFS", "HIKFS2.0", "IFS5"],
            description="Parser for Hikvision HIKFS/IFS filesystems and proprietary video index tables.",
            can_carve_deleted=True,
        )

    @property
    def signatures(self) -> List[bytes]:
        return [self.MAGIC_HIKF, self.MAGIC_HKFS, self.MAGIC_HKVS, self.MAGIC_IFS, self.MAGIC_HIKVISION, self.MAGIC_HIK_DATE]

    def probe(self, stream: BinaryIO, file_size: int) -> DetectionResult:
        stream.seek(0)
        # Probe sector 0 and sector 1 for superblock
        sample = stream.read(min(65536, file_size))
        
        has_hikvision = (self.MAGIC_HIKVISION in sample) or (self.MAGIC_HIK_DATE in sample)
        has_hikf = self.MAGIC_HIKF in sample
        has_hkfs = self.MAGIC_HKFS in sample
        has_ifs = self.MAGIC_IFS in sample
        hkvs_count = sample.count(self.MAGIC_HKVS)

        if has_hikvision or has_hikf or has_hkfs or has_ifs or hkvs_count > 0:
            confidence = 99 if has_hikvision else (95 if (has_hikf or has_ifs) else min(90, 60 + hkvs_count * 10))
            matched_sig = "HIKVISION" if has_hikvision else ("HIKF" if has_hikf else ("IFS" if has_ifs else "HKVS"))
            
            channels = self.parse_channels(stream, file_size)

            return DetectionResult(
                detected=True,
                vendor_name="Hikvision (HIKFS/IFS)",
                filesystem_type="HIKFS" if (has_hikvision or has_hikf or has_hkfs) else "IFS5",
                confidence_score=confidence,
                matched_signature=matched_sig,
                total_channels_detected=len(channels),
                details={
                    "has_hikvision_master_sector": has_hikvision,
                    "has_hikf_superblock": has_hikf,
                    "has_ifs_superblock": has_ifs,
                    "hkvs_packet_count": hkvs_count,
                    "channel_numbers": [c.channel_number for c in channels],
                }
            )

        return DetectionResult(
            detected=False,
            vendor_name="Hikvision (HIKFS/IFS)",
            filesystem_type="Unknown",
            confidence_score=0,
        )

    def parse_channels(self, stream: BinaryIO, file_size: int) -> List[ChannelInfo]:
        stream.seek(0)
        channels_found = set()
        
        # Check superblock in sector 0
        header = stream.read(512)
        if len(header) >= 32 and (header.startswith(self.MAGIC_HIKF) or header.startswith(self.MAGIC_HKFS)):
            # Bytes 16-19: Total configured channels
            total_ch = struct.unpack_from("<I", header, 16)[0]
            if 1 <= total_ch <= 64:
                for i in range(1, total_ch + 1):
                    channels_found.add(i)

        if not channels_found:
            # Fallback scan for HKVS stream packets
            stream.seek(0)
            data = stream.read(min(262144, file_size))
            pos = 0
            while True:
                idx = data.find(self.MAGIC_HKVS, pos)
                if idx == -1 or idx + 8 > len(data):
                    break
                # Channel number at offset +4 (1 byte)
                ch = data[idx + 4] + 1
                if 1 <= ch <= 64:
                    channels_found.add(ch)
                pos = idx + 4

        if not channels_found:
            channels_found.add(1)

        return [
            ChannelInfo(channel_number=ch, name=f"Hikvision Ch {ch:02d}", codec="H.264", resolution="1920x1080", fps=25)
            for ch in sorted(channels_found)
        ]

    def extract_recordings(
        self, stream: BinaryIO, file_size: int, output_dir: Optional[Path] = None
    ) -> Generator[ExtractedChunk, None, None]:
        """
        Extracts active recordings indexed on HIKFS volumes.
        """
        stream.seek(0)
        chunk_size = 1024 * 1024
        offset = 0
        
        current_chunks: Dict[int, Dict[str, Any]] = {}

        while offset < file_size:
            stream.seek(offset)
            buffer = stream.read(chunk_size)
            if not buffer:
                break
            
            pos = 0
            while True:
                idx = buffer.find(self.MAGIC_HKVS, pos)
                if idx == -1 or idx + 16 > len(buffer):
                    break
                
                abs_offset = offset + idx
                channel_num = buffer[idx + 4] + 1
                
                # Hikvision HKVS Packet layout: [HKVS (4)] [ch (1)] [flags (1)] [reserved (2)] [length (4)] [epoch (4)]
                length, raw_epoch = struct.unpack_from("<II", buffer, idx + 8)
                
                if 946684800 <= raw_epoch <= 2208988800:
                    dt = datetime.fromtimestamp(raw_epoch, tz=timezone.utc)
                else:
                    dt = datetime.now(timezone.utc)

                if channel_num in current_chunks:
                    active = current_chunks[channel_num]
                    if (dt - active["end_time"]).total_seconds() > 5:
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
                            carve_method="HIKFS_INDEX_PARSER",
                            codec="H.264"
                        )
                        current_chunks[channel_num] = {
                            "channel_number": channel_num,
                            "start_time": dt,
                            "end_time": dt,
                            "byte_offset": abs_offset,
                            "size_bytes": length if length > 0 else 512,
                        }
                    else:
                        active["end_time"] = max(active["end_time"], dt)
                        active["size_bytes"] += length if length > 0 else 512
                else:
                    current_chunks[channel_num] = {
                        "channel_number": channel_num,
                        "start_time": dt,
                        "end_time": dt,
                        "byte_offset": abs_offset,
                        "size_bytes": length if length > 0 else 512,
                    }

                pos = idx + 4
            
            offset += max(1, chunk_size - 64)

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
                carve_method="HIKFS_INDEX_PARSER",
                codec="H.264"
            )

    def carve_deleted(
        self, stream: BinaryIO, file_size: int, output_dir: Optional[Path] = None
    ) -> Generator[ExtractedChunk, None, None]:
        """
        Carves deleted Hikvision video packets from unallocated sectors.
        """
        stream.seek(0)
        sector_size = 512
        offset = 0

        while offset < file_size:
            stream.seek(offset)
            sector_data = stream.read(sector_size)
            if not sector_data or len(sector_data) < 16:
                break
            
            if sector_data.startswith(self.MAGIC_HKVS):
                flags = sector_data[5]
                channel_num = sector_data[4] + 1
                length, raw_epoch = struct.unpack_from("<II", sector_data, 8)
                
                dt = datetime.fromtimestamp(raw_epoch, tz=timezone.utc) if 946684800 <= raw_epoch <= 2208988800 else datetime.now(timezone.utc)
                
                # If deleted flag (0xFF or unindexed)
                if flags & 0x80 or flags == 0xFF:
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
                        carve_method="HIKFS_DELETED_CARVER",
                        codec="H.264"
                    )

            offset += sector_size
